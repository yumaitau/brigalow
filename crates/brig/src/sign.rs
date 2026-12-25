use brigalow_core::{
    policy::{Format, Policy, RequestState, SignRequest, Submission, Timestamp},
    Purpose,
};
use futures_util::StreamExt;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    ffi::OsString,
    io::{Read, Write},
    path::{Path, PathBuf},
};
use uuid::Uuid;
async fn bounded(response: reqwest::Response) -> Result<Vec<u8>, &'static str> {
    if !response.status().is_success() {
        return Err("server rejected request; no signature written");
    }
    let mut bytes = vec![];
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|_| "cannot read server response")?;
        if bytes.len().saturating_add(chunk.len()) > 1_048_576 {
            return Err("server response too large");
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}
fn write_new(path: &Path, bytes: &[u8]) -> Result<(), &'static str> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .map_err(|_| "cannot create output (existing files are never overwritten)")?;
    if file.write_all(bytes).and_then(|_| file.sync_all()).is_err() {
        let _ = std::fs::remove_file(path);
        return Err("cannot write output");
    }
    Ok(())
}
fn sidecar_path(output: &Path, suffix: &str) -> PathBuf {
    let mut path = output.as_os_str().to_os_string();
    path.push(suffix);
    PathBuf::from(path)
}

fn path_occupied(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok()
}

fn validate_policy_name(selector: &str) -> Result<(), &'static str> {
    if selector.is_empty()
        || selector.len() > 64
        || !selector
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err("invalid policy name");
    }
    Ok(())
}

fn check_policy(selector: &str, project: Uuid, policy: &Policy) -> Result<(), &'static str> {
    let matches = match Uuid::parse_str(selector) {
        Ok(id) => !id.is_nil() && policy.id == id,
        Err(_) => policy.name == selector,
    };
    if !matches || policy.project != project {
        return Err("policy response does not match requested policy and project");
    }
    if policy.purpose == Purpose::Intake {
        return Err("intake policies require file submission rather than digest signing");
    }
    Ok(())
}

fn check_sidecars(
    timestamp: Timestamp,
    token: Option<&[u8]>,
    attestation: bool,
    has_envelope: bool,
) -> Result<(), &'static str> {
    match (token, timestamp) {
        (None, Timestamp::Required) => return Err("required timestamp missing"),
        (Some(_), Timestamp::Disabled) => return Err("unexpected timestamp"),
        (Some([]), _) => return Err("empty timestamp"),
        _ => {}
    }
    if attestation != has_envelope {
        return Err("attestation response does not match policy");
    }
    Ok(())
}

fn check_terminal_state(state: RequestState) -> Result<(), &'static str> {
    match state {
        RequestState::Signed => Ok(()),
        RequestState::Rejected => Err("signing request was rejected"),
        RequestState::Expired => Err("signing request expired before approval"),
        RequestState::Failed => Err("signing request failed"),
        _ => Err("signature response does not match request"),
    }
}

fn parse_args(args: &[OsString]) -> Result<(BTreeMap<&str, &str>, PathBuf), &'static str> {
    let mut options = BTreeMap::new();
    let mut file = None;
    let mut i = 0;
    let mut flags_done = false;
    while i < args.len() {
        let value = args[i].to_str().ok_or("arguments must be UTF-8")?;
        if !flags_done && value == "--" {
            flags_done = true;
            i += 1;
            continue;
        }
        if !flags_done && value.starts_with("--") {
            if ![
                "--policy",
                "--format",
                "--project",
                "--org",
                "--server",
                "--output",
                "--ca-file",
                "--sbom",
            ]
            .contains(&value)
                || i + 1 >= args.len()
                || options
                    .insert(
                        value,
                        args[i + 1].to_str().ok_or("arguments must be UTF-8")?,
                    )
                    .is_some()
            {
                return Err("invalid or duplicate option");
            }
            i += 2;
        } else {
            if file.replace(PathBuf::from(&args[i])).is_some() {
                return Err("expected one artifact");
            }
            i += 1;
        }
    }
    let path = file.ok_or("artifact required")?;
    Ok((options, path))
}

pub async fn run(args: &[OsString]) -> Result<(), &'static str> {
    if args.len() == 1 && (args[0] == "--help" || args[0] == "-h") {
        println!("usage: brig sign --server <https://origin> --org <uuid> --project <uuid> --policy <id|name> --output <file> [--format raw|cms] [--sbom <sbom.json>] [--ca-file <pem>] [--] <artifact>");
        return Ok(());
    }
    let (options, path) = parse_args(args)?;
    let required = |name| {
        options
            .get(name)
            .copied()
            .ok_or("required: --server --org --project --policy --output and artifact")
    };
    let org: Uuid = required("--org")?
        .parse()
        .map_err(|_| "invalid organisation")?;
    let project: Uuid = required("--project")?
        .parse()
        .map_err(|_| "invalid project")?;
    if org.is_nil() {
        return Err("invalid organisation");
    }
    if project.is_nil() {
        return Err("invalid project");
    }
    let base = reqwest::Url::parse(required("--server")?).map_err(|_| "invalid server URL")?;
    if base.scheme() != "https"
        || base.host_str().is_none()
        || !base.username().is_empty()
        || base.password().is_some()
        || base.path() != "/"
        || base.query().is_some()
        || base.fragment().is_some()
    {
        return Err("server requires HTTPS origin without path or URL credentials");
    }
    let token = std::env::var("BRIGALOW_TOKEN").map_err(|_| "BRIGALOW_TOKEN required")?;
    if token.is_empty() || token.chars().any(char::is_control) {
        return Err("BRIGALOW_TOKEN must be non-empty without control characters");
    }
    let mut builder = reqwest::Client::builder()
        .https_only(true)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(120));
    if let Some(path) = options.get("--ca-file") {
        let mut cert = Vec::new();
        std::fs::File::open(path)
            .map_err(|_| "cannot read server CA")?
            .take(262_145)
            .read_to_end(&mut cert)
            .map_err(|_| "cannot read server CA")?;
        if cert.len() > 262_144 {
            return Err("invalid server CA");
        }
        let certs =
            reqwest::Certificate::from_pem_bundle(&cert).map_err(|_| "invalid server CA")?;
        if certs.is_empty() {
            return Err("invalid server CA");
        }
        for root in certs {
            builder = builder.add_root_certificate(root);
        }
    }
    let client = builder
        .build()
        .map_err(|_| "cannot initialise HTTP client")?;
    let selector = required("--policy")?;
    let url = if let Ok(id) = selector.parse::<Uuid>() {
        if id.is_nil() {
            return Err("invalid policy name");
        }
        base.join(&format!("v1/orgs/{org}/policies/{id}"))
    } else {
        validate_policy_name(selector)?;
        base.join(&format!(
            "v1/orgs/{org}/projects/{project}/policies/{selector}"
        ))
    }
    .map_err(|_| "invalid policy URL")?;
    let policy: Policy = serde_json::from_slice(
        &bounded(
            client
                .get(url)
                .bearer_auth(&token)
                .send()
                .await
                .map_err(|_| "server connection failed")?,
        )
        .await?,
    )
    .map_err(|_| "invalid policy response")?;
    check_policy(selector, project, &policy)?;
    let sbom = match options.get("--sbom") {
        Some(sbom_path) => {
            if !policy.attestation {
                return Err("policy does not have attestation enabled for SBOM signing");
            }
            let mut bytes = Vec::new();
            std::fs::File::open(sbom_path)
                .map_err(|_| "cannot read SBOM file")?
                .take(brigalow_core::sbom::MAX_SBOM_BYTES as u64 + 1)
                .read_to_end(&mut bytes)
                .map_err(|_| "cannot read SBOM file")?;
            if bytes.len() > brigalow_core::sbom::MAX_SBOM_BYTES {
                return Err("SBOM exceeds 512 KiB limit");
            }
            let value: serde_json::Value =
                serde_json::from_slice(&bytes).map_err(|_| "SBOM must be valid JSON")?;
            brigalow_core::sbom::validate(&value)?;
            Some(value)
        }
        None => None,
    };
    let output = PathBuf::from(required("--output")?);
    if output.as_os_str().is_empty() {
        return Err("invalid output path");
    }
    if path_occupied(&output)
        || (policy.timestamp != brigalow_core::policy::Timestamp::Disabled
            && path_occupied(&sidecar_path(&output, ".tsr")))
        || (policy.attestation && path_occupied(&sidecar_path(&output, ".dsse.json")))
        || (sbom.is_some() && path_occupied(&sidecar_path(&output, ".sbom.dsse.json")))
    {
        return Err("output already exists");
    }
    let format = match options.get("--format").copied().unwrap_or("raw") {
        "raw" => Format::Raw,
        "cms" => Format::Cms,
        _ => return Err("format must be raw or cms"),
    };
    let name = path
        .file_name()
        .and_then(|v| v.to_str())
        .ok_or("invalid artifact name")?
        .to_string();
    if name.trim().is_empty() || name.chars().count() > 200 || name.chars().any(char::is_control) {
        return Err("invalid artifact name");
    }
    let mut reader = std::fs::File::open(path).map_err(|_| "cannot read artifact")?;
    if reader
        .metadata()
        .map_err(|_| "cannot read artifact")?
        .is_dir()
    {
        return Err("artifact path is a directory");
    }
    let mut hash = Sha256::new();
    let mut buffer = [0u8; 65536];
    loop {
        let n = reader
            .read(&mut buffer)
            .map_err(|_| "cannot hash artifact")?;
        if n == 0 {
            break;
        }
        hash.update(&buffer[..n]);
    }
    let has_sbom = sbom.is_some();
    let submission = Submission {
        request_id: Uuid::new_v4(),
        policy: policy.id,
        digest_alg: brigalow_core::keys::DigestAlgorithm::Sha256,
        digest: hash.finalize().into(),
        artifact_name: name,
        format,
        metadata: Default::default(),
        sbom,
    };
    let url = base
        .join(&format!("v1/orgs/{org}/projects/{project}/sign-requests"))
        .map_err(|_| "invalid signing URL")?;
    eprintln!("Submitting request {}", submission.request_id);
    let response = client
        .post(url)
        .bearer_auth(&token)
        .json(&submission)
        .send()
        .await
        .map_err(|_| "signing request interrupted; check request status before retry")?;
    let mut result: SignRequest = serde_json::from_slice(&bounded(response).await?)
        .map_err(|_| "invalid signing response")?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(300);
    while matches!(
        result.state,
        RequestState::AwaitingApproval | RequestState::Gating | RequestState::Signing
    ) {
        if std::time::Instant::now() >= deadline {
            return Err("approval still pending; query the submitted request ID (do not resubmit)");
        }
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        let status = base
            .join(&format!("v1/orgs/{org}/requests/{}", submission.request_id))
            .map_err(|_| "invalid status URL")?;
        result = serde_json::from_slice(
            &bounded(
                client
                    .get(status)
                    .bearer_auth(&token)
                    .send()
                    .await
                    .map_err(|_| "cannot retrieve request status")?,
            )
            .await?,
        )
        .map_err(|_| "invalid request status")?;
    }
    check_terminal_state(result.state)?;
    if result.submission.request_id != submission.request_id
        || result.submission.digest_alg != submission.digest_alg
        || result.submission.digest != submission.digest
        || result.submission.policy != policy.id
        || result.submission.format != submission.format
        || result.project != project
    {
        return Err("signature response does not match request");
    }
    check_sidecars(
        policy.timestamp,
        result.timestamp.as_deref(),
        policy.attestation,
        result.attestation.is_some(),
    )?;
    if has_sbom != result.sbom_attestation.is_some() {
        return Err("SBOM attestation response does not match request");
    }
    let signature = result
        .output
        .filter(|s| !s.is_empty())
        .ok_or("signature missing")?;
    let mut files = vec![];
    if let Some(token) = result.timestamp {
        files.push((sidecar_path(&output, ".tsr"), token));
    }
    if let Some(envelope) = result.attestation {
        files.push((
            sidecar_path(&output, ".dsse.json"),
            serde_json::to_vec(&envelope).map_err(|_| "invalid attestation")?,
        ));
    }
    if let Some(sbom_env) = result.sbom_attestation {
        files.push((
            sidecar_path(&output, ".sbom.dsse.json"),
            serde_json::to_vec(&sbom_env).map_err(|_| "invalid SBOM attestation")?,
        ));
    }
    files.push((output, signature));
    if files.iter().any(|(path, _)| path_occupied(path)) {
        return Err("output already exists");
    }
    let mut created = vec![];
    for (path, bytes) in &files {
        if let Err(error) = write_new(path, bytes) {
            for owned in created {
                let _ = std::fs::remove_file(owned);
            }
            return Err(error);
        }
        created.push(path);
    }
    println!("Signed request {}", submission.request_id);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lookup_must_match_original_selector_and_project() {
        let id = Uuid::new_v4();
        let project = Uuid::new_v4();
        let policy = serde_json::from_value(serde_json::json!({
            "id": id, "project": project, "name": "test", "key": Uuid::new_v4(),
            "purpose": "test", "claims": {}, "algorithms": ["p256"], "timestamp": "disabled"
        }))
        .unwrap();
        assert!(check_policy("test", project, &policy).is_ok());
        assert!(check_policy(&id.to_string(), project, &policy).is_ok());
        assert!(check_policy("release", project, &policy).is_err());
        assert!(check_policy(&Uuid::new_v4().to_string(), project, &policy).is_err());
        assert!(check_policy(&Uuid::nil().to_string(), project, &policy).is_err());
        assert!(check_policy("test", Uuid::new_v4(), &policy).is_err());

        let intake_policy: Policy = serde_json::from_value(serde_json::json!({
            "id": id, "project": project, "name": "scripts", "key": Uuid::new_v4(),
            "purpose": "intake", "claims": {}, "algorithms": ["rsa3072"], "timestamp": "disabled"
        }))
        .unwrap();
        assert_eq!(
            check_policy("scripts", project, &intake_policy),
            Err("intake policies require file submission rather than digest signing")
        );
        assert!(validate_policy_name("valid-policy-1").is_ok());
        assert!(validate_policy_name("").is_err());
        assert!(validate_policy_name(&"a".repeat(65)).is_err());
        assert!(validate_policy_name("Bad_Name").is_err());
    }

    #[test]
    fn path_occupied_detects_dangling_symlinks_and_sidecars() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("missing-target");
        let link = dir.path().join("out.sig");
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&target, &link).unwrap();
            assert!(!link.exists());
            assert!(path_occupied(&link));
        }
        assert_eq!(
            sidecar_path(Path::new("/tmp/release.sig"), ".tsr"),
            PathBuf::from("/tmp/release.sig.tsr")
        );
        assert_eq!(
            sidecar_path(Path::new("/tmp/release.sig"), ".dsse.json"),
            PathBuf::from("/tmp/release.sig.dsse.json")
        );
    }

    #[test]
    fn require_policy_outputs_before_writing_files() {
        assert!(check_sidecars(Timestamp::Required, None, false, false).is_err());
        assert!(check_sidecars(Timestamp::Required, Some(&[]), false, false).is_err());
        assert!(check_sidecars(Timestamp::Disabled, Some(&[1]), false, false).is_err());
        assert!(check_sidecars(Timestamp::Optional, None, true, false).is_err());
        assert!(check_sidecars(Timestamp::Optional, None, false, true).is_err());
        assert!(check_sidecars(Timestamp::Optional, None, false, false).is_ok());
        assert!(check_sidecars(Timestamp::Required, Some(&[1]), true, true).is_ok());
    }

    #[test]
    fn terminal_states_report_actionable_errors() {
        assert!(check_terminal_state(RequestState::Signed).is_ok());
        assert_eq!(
            check_terminal_state(RequestState::Rejected),
            Err("signing request was rejected")
        );
        assert_eq!(
            check_terminal_state(RequestState::Expired),
            Err("signing request expired before approval")
        );
        assert_eq!(
            check_terminal_state(RequestState::Failed),
            Err("signing request failed")
        );
    }

    #[test]
    fn parse_args_supports_double_dash_for_leading_dash_artifacts() {
        let args: Vec<OsString> = ["--output", "out.sig", "--", "--weird.bin"]
            .into_iter()
            .map(OsString::from)
            .collect();
        let (opts, path) = parse_args(&args).unwrap();
        assert_eq!(opts.get("--output"), Some(&"out.sig"));
        assert_eq!(path, PathBuf::from("--weird.bin"));

        let extra: Vec<OsString> = ["--", "a.bin", "b.bin"]
            .into_iter()
            .map(OsString::from)
            .collect();
        assert_eq!(parse_args(&extra), Err("expected one artifact"));
    }
}
