use brigalow_core::{
    policy::{Format, Policy, RequestState, SignRequest, Submission, Timestamp},
    Purpose,
};
use futures_util::StreamExt;
use sha2::{Digest, Sha256};
use std::{
    borrow::Cow,
    collections::BTreeMap,
    ffi::OsString,
    io::{Read, Write},
    path::{Path, PathBuf},
};
use uuid::Uuid;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    LookupPolicy,
    Submit,
    PollStatus,
}

fn http_status_error(step: Step, status: reqwest::StatusCode) -> Cow<'static, str> {
    let code = status.as_u16();
    if status.is_redirection() {
        return Cow::Owned(format!(
            "server returned a redirect (HTTP {code}); redirects are not followed; check --server; no signature written"
        ));
    }
    match status {
        reqwest::StatusCode::BAD_REQUEST => Cow::Borrowed(
            "server rejected malformed request (HTTP 400): check artifact name and request options; no signature written",
        ),
        reqwest::StatusCode::UNAUTHORIZED => match step {
            Step::PollStatus => Cow::Borrowed(
                "authentication failed (HTTP 401) while checking request status: BRIGALOW_TOKEN may have expired; get a new one, then run this again with --request and the ID above (do not resubmit); no signature written",
            ),
            Step::LookupPolicy | Step::Submit => Cow::Borrowed(
                "authentication failed (HTTP 401): check BRIGALOW_TOKEN (missing, expired, revoked, or wrong issuer/audience); no signature written",
            ),
        },
        reqwest::StatusCode::FORBIDDEN => match step {
            Step::LookupPolicy => Cow::Borrowed(
                "access denied (HTTP 403) reading policy: credential lacks permission to read this policy; no signature written",
            ),
            Step::Submit => Cow::Borrowed(
                "signing request forbidden (HTTP 403): check submit permission, verified claims, key state (active), release window, and pre-sign checks; see the audit log for this request ID; no signature written",
            ),
            Step::PollStatus => Cow::Borrowed(
                "access denied (HTTP 403) reading request status: credential lacks permission to read this request; no signature written",
            ),
        },
        reqwest::StatusCode::NOT_FOUND => match step {
            Step::LookupPolicy => Cow::Borrowed(
                "policy not found (HTTP 404): check --org, --project, --policy, and token scope; no signature written",
            ),
            Step::Submit => Cow::Borrowed(
                "project or policy not found (HTTP 404): check --org, --project, --policy, and token scope; no signature written",
            ),
            Step::PollStatus => Cow::Borrowed(
                "signing request not found (HTTP 404): check --org and token scope; no signature written",
            ),
        },
        reqwest::StatusCode::CONFLICT => Cow::Borrowed(
            "request conflict (HTTP 409): request ID already exists or conflicted with a concurrent update; check request status before retrying; no signature written",
        ),
        reqwest::StatusCode::UNPROCESSABLE_ENTITY => Cow::Borrowed(
            "server rejected request inputs (HTTP 422): check algorithm, format, and policy requirements; no signature written",
        ),
        reqwest::StatusCode::TOO_MANY_REQUESTS => match step {
            Step::PollStatus => Cow::Borrowed(
                "rate limited (HTTP 429) while checking request status: wait, then run this again with --request and the ID above (do not resubmit); no signature written",
            ),
            Step::LookupPolicy | Step::Submit => Cow::Borrowed(
                "rate limited (HTTP 429): too many requests for this credential; wait before retrying; no signature written",
            ),
        },
        reqwest::StatusCode::BAD_GATEWAY => match step {
            Step::Submit => Cow::Borrowed(
                "signing or timestamping failed (HTTP 502): the signing backend, certificate, or required timestamp service failed; check the server log and query request status before retrying; no signature written",
            ),
            Step::LookupPolicy => Cow::Borrowed(
                "server gateway error (HTTP 502): upstream signing service failed; no signature written",
            ),
            Step::PollStatus => Cow::Borrowed(
                "server gateway error (HTTP 502) while checking request status: run this again later with --request and the ID above (do not resubmit); no signature written",
            ),
        },
        reqwest::StatusCode::SERVICE_UNAVAILABLE => match step {
            Step::LookupPolicy => Cow::Borrowed(
                "server unavailable (HTTP 503): signing backend or database is unavailable; retry later; no signature written",
            ),
            Step::Submit | Step::PollStatus => Cow::Borrowed(
                "server unavailable (HTTP 503): signing backend or database is unavailable; run this again later with --request and the ID above (do not resubmit); no signature written",
            ),
        },
        _ if status.is_server_error() => match step {
            Step::LookupPolicy => Cow::Owned(format!(
                "server error (HTTP {code}) while looking up policy; no signature written"
            )),
            Step::Submit | Step::PollStatus => Cow::Owned(format!(
                "server error (HTTP {code}): run this again later with --request and the ID above (do not resubmit); no signature written"
            )),
        },
        _ => Cow::Owned(format!(
            "server rejected request (HTTP {code}); no signature written"
        )),
    }
}

fn transport_error(step: Step, timeout: bool) -> &'static str {
    match (step, timeout) {
        (Step::LookupPolicy, true) => {
            "timed out connecting to server while looking up policy; check --server and network access"
        }
        (Step::LookupPolicy, false) => {
            "server connection failed: check --server, TLS trust (--ca-file), and network access"
        }
        (Step::Submit, true) => {
            "signing request timed out; run this again with --request and the ID above to see if it arrived (do not blindly resubmit)"
        }
        (Step::Submit, false) => {
            "signing request interrupted; run this again with --request and the ID above to see if it arrived (do not blindly resubmit)"
        }
        (Step::PollStatus, true) => {
            "timed out while checking request status; run this again with --request and the ID above (do not resubmit)"
        }
        (Step::PollStatus, false) => {
            "cannot retrieve request status; run this again with --request and the ID above (do not resubmit)"
        }
    }
}

fn wait_timeout_error(state: RequestState) -> &'static str {
    match state {
        RequestState::AwaitingApproval => {
            "approval still pending; run this again with --request and the ID above (do not resubmit)"
        }
        RequestState::Gating => {
            "pre-sign check still running; run this again with --request and the ID above (do not resubmit)"
        }
        RequestState::Signing => {
            "signing still in progress; run this again with --request and the ID above (do not resubmit)"
        }
        _ => "request still in progress; run this again with --request and the ID above (do not resubmit)",
    }
}

async fn bounded(response: reqwest::Response, step: Step) -> Result<Vec<u8>, Cow<'static, str>> {
    let status = response.status();
    if !status.is_success() {
        return Err(http_status_error(step, status));
    }
    let mut bytes = vec![];
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|_| Cow::Borrowed("cannot read server response"))?;
        if bytes.len().saturating_add(chunk.len()) > 1_048_576 {
            return Err(Cow::Borrowed("server response too large"));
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

fn is_safe_claim_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

fn is_safe_gate_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn failed_gate_names(gate_results: &[brigalow_core::gates::Result]) -> Vec<&str> {
    let mut names = Vec::new();
    for result in gate_results {
        if !result.passed
            && is_safe_gate_name(&result.gate)
            && !names.contains(&result.gate.as_str())
        {
            names.push(result.gate.as_str());
            if names.len() == 8 {
                break;
            }
        }
    }
    names
}

/// Either key ends a request with the same code. If it needed a build record, nobody here can tell which one it was.
fn which_key(request: &SignRequest) -> Option<&str> {
    match request.failure.as_deref() {
        Some("key_off") if request.record_key().is_some() => Some("either_key_off"),
        failure => failure,
    }
}

fn check_terminal_state(
    state: RequestState,
    failure: Option<&str>,
    gate_results: &[brigalow_core::gates::Result],
) -> Result<(), Cow<'static, str>> {
    match state {
        RequestState::Signed => Ok(()),
        RequestState::Expired => Err(Cow::Borrowed("signing request expired before approval")),
        RequestState::Rejected => Err(match failure {
            Some("approval_denied") => {
                Cow::Borrowed("signing request was rejected: denied by an approver")
            }
            Some("withdrawn") => {
                Cow::Borrowed("signing request was withdrawn by the person who sent it")
            }
            Some("either_key_off") => Cow::Borrowed(
                "signing request was rejected: signing key, or the key for its build record, is disabled or retired; Policies in Brigalow says which; ask a key custodian or switch to a policy with active keys",
            ),
            Some("key_off") => Cow::Borrowed(
                "signing request was rejected: signing key is disabled or retired; ask a key custodian or switch to a policy with an active key",
            ),
            Some("key_binding") => Cow::Borrowed(
                "signing request was rejected: policy key binding is invalid (key inactive, wrong purpose, untrusted, or lab mode restriction)",
            ),
            Some("algorithm") => Cow::Borrowed(
                "signing request was rejected: key algorithm is not permitted by this policy",
            ),
            Some("role") => Cow::Borrowed(
                "signing request was rejected: credential lacks the Submitter role",
            ),
            Some("scope") => Cow::Borrowed(
                "signing request was rejected: credential is not scoped to this project and policy",
            ),
            Some("unknown_policy_or_project") => {
                Cow::Borrowed("signing request was rejected: policy or project was not found")
            }
            Some("attestation_claims_required") => Cow::Borrowed(
                "signing request was rejected: policy requires verified workload OIDC claims (iss, sub, repository, sha, workflow) for build provenance",
            ),
            Some("credential_reissuance_required") => Cow::Borrowed(
                "signing request was rejected: API token must be reissued to submit requests that require approval",
            ),
            Some("release_window_required_or_exhausted") => Cow::Borrowed(
                "signing request was rejected: offline key has no open release window or its signature cap is reached; ask a key custodian to open a window",
            ),
            Some("policy_changed") => Cow::Borrowed(
                "signing request was rejected: policy changed while the request was waiting; resubmit against the current policy",
            ),
            Some("gate_failed") => {
                let failed = failed_gate_names(gate_results);
                if failed.is_empty() {
                    Cow::Borrowed("signing request was rejected: a required pre-sign check failed")
                } else {
                    Cow::Owned(format!(
                        "signing request was rejected: required pre-sign check failed ({})",
                        failed.join(", ")
                    ))
                }
            }
            Some(code) if code.starts_with("claim:") => {
                let claim = &code["claim:".len()..];
                if is_safe_claim_name(claim) {
                    Cow::Owned(format!(
                        "signing request was rejected: verified claim '{claim}' did not match policy"
                    ))
                } else {
                    Cow::Borrowed(
                        "signing request was rejected: verified identity claims did not match policy",
                    )
                }
            }
            _ => Cow::Borrowed("signing request was rejected"),
        }),
        RequestState::Failed => Err(match failure {
            Some("signing_or_timestamp_failed") => Cow::Borrowed(
                "signing request failed: signing backend, certificate validation, or required timestamp service failed; check the server log",
            ),
            Some("certificate_expired") => Cow::Borrowed(
                "signing request failed: the signing certificate has expired; ask a key custodian or switch to a policy whose certificate is current",
            ),
            Some("certificate_revoked") => Cow::Borrowed(
                "signing request failed: the certificate authority has revoked the signing certificate; tell a key custodian",
            ),
            Some("revocation_unknown") => Cow::Borrowed(
                "signing request failed: the server has no current list from the certificate authority, so it can't tell whether the signing certificate was revoked; try again later",
            ),
            Some("timestamp_unavailable") => Cow::Borrowed(
                "signing request failed: the timestamp service isn't available; try again later",
            ),
            Some("timestamp_untrusted") => Cow::Borrowed(
                "signing request failed: the timestamp service sent an answer that couldn't be trusted; if it happens again, ask an administrator to check whether its certificate has changed",
            ),
            Some("signing_outcome_unknown") => Cow::Borrowed(
                "signing request failed: signing outcome is unknown after dispatch timeout; reconcile with server and HSM audit logs before retrying (do not blindly resubmit)",
            ),
            Some("gate_interrupted") => Cow::Borrowed(
                "signing request failed: pre-sign check was interrupted before finishing; check request status before retrying",
            ),
            Some("either_key_off") => Cow::Borrowed(
                "signing request failed: signing key, or the key for its build record, is disabled or retired; Policies in Brigalow says which; ask a key custodian or switch to a policy with active keys",
            ),
            Some("key_off") => Cow::Borrowed(
                "signing request failed: signing key is disabled or retired; ask a key custodian or switch to a policy with an active key",
            ),
            Some("signing_unavailable" | "store_unavailable" | "signing_request_failed") => {
                Cow::Borrowed(
                    "signing request failed: signing service was unavailable; check request status and server log before retrying",
                )
            }
            _ => Cow::Borrowed("signing request failed"),
        }),
        _ => Err(Cow::Borrowed("signature response does not match request")),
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
                "--request",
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

/// Why a call didn't work.
#[derive(Debug)]
enum Trouble {
    /// The server or its database is away, or too busy. The request itself may be fine.
    Passing(Cow<'static, str>),
    /// Asking again would get the same answer.
    Final(Cow<'static, str>),
}
impl Trouble {
    fn why(self) -> Cow<'static, str> {
        match self {
            Self::Passing(why) | Self::Final(why) => why,
        }
    }
}
async fn ask(request: reqwest::RequestBuilder, step: Step) -> Result<SignRequest, Trouble> {
    let response = request
        .send()
        .await
        .map_err(|e| Trouble::Passing(transport_error(step, e.is_timeout()).into()))?;
    let status = response.status();
    let passing = status.is_server_error()
        || status == reqwest::StatusCode::TOO_MANY_REQUESTS
        || status.is_success();
    let bytes = bounded(response, step).await.map_err(|why| match passing {
        true => Trouble::Passing(why),
        false => Trouble::Final(why),
    })?;
    serde_json::from_slice(&bytes)
        .map_err(|_| Trouble::Final("invalid response about the request".into()))
}
/// Asks again while the trouble may pass, until `deadline`. Giving up early costs a second approval and a second
/// signature, because whoever runs this again makes a new request.
async fn patient<F>(
    mut ask: impl FnMut() -> F,
    deadline: std::time::Instant,
    wait: std::time::Duration,
) -> Result<SignRequest, Trouble>
where
    F: std::future::Future<Output = Result<SignRequest, Trouble>>,
{
    let mut told = false;
    loop {
        match ask().await {
            Err(Trouble::Passing(why)) if std::time::Instant::now() + wait < deadline => {
                if !told {
                    eprintln!("{why}. Still trying.");
                    told = true;
                }
                tokio::time::sleep(wait).await;
            }
            done => return done,
        }
    }
}

/// Whether this is the server's record of exactly what was sent. The name isn't compared, because only the digest is signed.
fn answers(found: &SignRequest, sent: &Submission, project: Uuid) -> bool {
    let theirs = &found.submission;
    theirs.request_id == sent.request_id
        && theirs.digest_alg == sent.digest_alg
        && theirs.digest == sent.digest
        && theirs.policy == sent.policy
        && theirs.format == sent.format
        && found.project == project
}

pub async fn run(args: &[OsString]) -> Result<(), Cow<'static, str>> {
    if args.len() == 1 && (args[0] == "--help" || args[0] == "-h") {
        println!("usage: brig sign --server <https://origin> --org <uuid> --project <uuid> --policy <id|name> --output <file> [--format raw|cms] [--ca-file <pem>] [--request <uuid>] [--] <artifact>\n\n--request collects the signature for a request you sent earlier, such as one that was waiting for approval. Keep everything else the same.");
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
        return Err(Cow::Borrowed("invalid organisation"));
    }
    if project.is_nil() {
        return Err(Cow::Borrowed("invalid project"));
    }
    let earlier = match options.get("--request") {
        Some(id) => match id.parse::<Uuid>() {
            Ok(id) if !id.is_nil() => Some(id),
            _ => return Err(Cow::Borrowed("invalid request ID")),
        },
        None => None,
    };
    let base = reqwest::Url::parse(required("--server")?).map_err(|_| "invalid server URL")?;
    if base.scheme() != "https"
        || base.host_str().is_none()
        || !base.username().is_empty()
        || base.password().is_some()
        || base.path() != "/"
        || base.query().is_some()
        || base.fragment().is_some()
    {
        return Err(Cow::Borrowed(
            "server requires HTTPS origin without path or URL credentials",
        ));
    }
    let token = std::env::var("BRIGALOW_TOKEN").map_err(|_| "BRIGALOW_TOKEN required")?;
    if token.is_empty() || token.chars().any(char::is_control) {
        return Err(Cow::Borrowed(
            "BRIGALOW_TOKEN must be non-empty without control characters",
        ));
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
            return Err(Cow::Borrowed("invalid server CA"));
        }
        let certs =
            reqwest::Certificate::from_pem_bundle(&cert).map_err(|_| "invalid server CA")?;
        if certs.is_empty() {
            return Err(Cow::Borrowed("invalid server CA"));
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
            return Err(Cow::Borrowed("invalid policy name"));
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
                .map_err(|e| transport_error(Step::LookupPolicy, e.is_timeout()))?,
            Step::LookupPolicy,
        )
        .await?,
    )
    .map_err(|_| "invalid policy response")?;
    check_policy(selector, project, &policy)?;
    let output = PathBuf::from(required("--output")?);
    if output.as_os_str().is_empty() {
        return Err(Cow::Borrowed("invalid output path"));
    }
    if path_occupied(&output)
        || (policy.timestamp != brigalow_core::policy::Timestamp::Disabled
            && path_occupied(&sidecar_path(&output, ".tsr")))
        || (policy.attestation && path_occupied(&sidecar_path(&output, ".dsse.json")))
    {
        return Err(Cow::Borrowed("output already exists"));
    }
    let format = match options.get("--format").copied().unwrap_or("raw") {
        "raw" => Format::Raw,
        "cms" => Format::Cms,
        _ => return Err(Cow::Borrowed("format must be raw or cms")),
    };
    let name = path
        .file_name()
        .and_then(|v| v.to_str())
        .ok_or("invalid artifact name")?
        .to_string();
    if name.trim().is_empty() || name.chars().count() > 200 || name.chars().any(char::is_control) {
        return Err(Cow::Borrowed("invalid artifact name"));
    }
    let mut reader = std::fs::File::open(path).map_err(|_| "cannot read artifact")?;
    if reader
        .metadata()
        .map_err(|_| "cannot read artifact")?
        .is_dir()
    {
        return Err(Cow::Borrowed("artifact path is a directory"));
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
    let submission = Submission {
        request_id: earlier.unwrap_or_else(Uuid::new_v4),
        policy: policy.id,
        digest_alg: brigalow_core::keys::DigestAlgorithm::Sha256,
        digest: hash.finalize().to_vec(),
        artifact_name: name,
        format,
        metadata: Default::default(),
    };
    let status = base
        .join(&format!("v1/orgs/{org}/requests/{}", submission.request_id))
        .map_err(|_| "invalid status URL")?;
    const AGAIN: std::time::Duration = std::time::Duration::from_secs(5);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(300);
    let look = || {
        ask(
            client.get(status.clone()).bearer_auth(&token),
            Step::PollStatus,
        )
    };
    let mut result = if earlier.is_some() {
        eprintln!("Collecting request {}", submission.request_id);
        let found = patient(look, deadline, AGAIN).await.map_err(Trouble::why)?;
        // Said now, rather than after waiting for a signature that belongs to something else.
        if !answers(&found, &submission, project) {
            return Err(Cow::Borrowed("that request is for a different file, project, policy or format; use the same ones as when you sent it; no signature written"));
        }
        found
    } else {
        let url = base
            .join(&format!("v1/orgs/{org}/projects/{project}/sign-requests"))
            .map_err(|_| "invalid signing URL")?;
        eprintln!("Submitting request {}", submission.request_id);
        let send = client.post(url).bearer_auth(&token).json(&submission);
        match ask(send, Step::Submit).await {
            Ok(sent) => sent,
            // It may have been saved before that happened. It's never sent twice.
            Err(Trouble::Passing(why)) => {
                eprintln!("{why}");
                eprintln!(
                    "Checking whether request {} arrived.",
                    submission.request_id
                );
                // The server may still be working on it, even though the connection was lost.
                let settled = std::time::Instant::now() + std::time::Duration::from_secs(30);
                loop {
                    match patient(look, deadline, AGAIN).await {
                        Ok(found) => break found,
                        Err(Trouble::Final(other)) if other.contains("HTTP 404") => {
                            if std::time::Instant::now() >= settled {
                                return Err("the server had a problem and never got the request, so it's safe to run this again; no signature written".into());
                            }
                            tokio::time::sleep(AGAIN).await;
                        }
                        Err(_) => return Err(why),
                    }
                }
            }
            Err(Trouble::Final(why)) => return Err(why),
        }
    };
    while matches!(
        result.state,
        RequestState::AwaitingApproval | RequestState::Gating | RequestState::Signing
    ) {
        if std::time::Instant::now() >= deadline {
            return Err(Cow::Borrowed(wait_timeout_error(result.state)));
        }
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        result = patient(look, deadline, AGAIN).await.map_err(Trouble::why)?;
    }
    check_terminal_state(result.state, which_key(&result), &result.gate_results)?;
    if !answers(&result, &submission, project) {
        return Err(Cow::Borrowed("signature response does not match request"));
    }
    check_sidecars(
        policy.timestamp,
        result.timestamp.as_deref(),
        policy.attestation,
        result.attestation.is_some(),
    )?;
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
    files.push((output, signature));
    if files.iter().any(|(path, _)| path_occupied(path)) {
        return Err(Cow::Borrowed("output already exists"));
    }
    let mut created = vec![];
    for (path, bytes) in &files {
        if let Err(error) = write_new(path, bytes) {
            for owned in created {
                let _ = std::fs::remove_file(owned);
            }
            return Err(Cow::Borrowed(error));
        }
        created.push(path);
    }
    println!("Signed request {}", submission.request_id);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn waiting_survives_trouble_that_passes() {
        use std::{cell::RefCell, time::Duration};
        let signed = || -> SignRequest {
            serde_json::from_value(serde_json::json!({
                "submission": {"request_id": Uuid::nil(), "policy": Uuid::nil(), "digest_alg": "sha256", "digest": vec![0; 32],
                               "artifact_name": "a", "format": "raw", "metadata": {}},
                "project": Uuid::nil(), "requester": "x", "verified_claims": {}, "state": "signed", "policy": null,
                "key": null, "output": null, "timestamp": null, "failure": null, "approval": null
            }))
            .unwrap()
        };
        let away = || Err(Trouble::Passing("away".into()));
        let run = |answers: Vec<Result<SignRequest, Trouble>>, patience: Duration| async move {
            let count = answers.len();
            let left = RefCell::new(answers.into_iter());
            let ask = || {
                let answer = left.borrow_mut().next().expect("it asked too often");
                async { answer }
            };
            let deadline = std::time::Instant::now() + patience;
            let end = patient(ask, deadline, Duration::from_millis(1)).await;
            let asked = count - left.borrow().len();
            (end, asked)
        };
        let long = Duration::from_secs(60);
        let back = run(vec![away(), away(), Ok(signed())], long).await;
        assert!(matches!(back, (Ok(_), 3)));
        // Another go wouldn't change these.
        let gone = vec![Err(Trouble::Final("not found".into())), Ok(signed())];
        assert!(matches!(run(gone, long).await, (Err(Trouble::Final(_)), 1)));
        // It gives up when the time is up, and says why.
        let end = run(vec![away(), away()], Duration::ZERO).await;
        assert!(matches!(end, (Err(Trouble::Passing(_)), 1)));
    }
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
    fn a_key_thats_off_is_only_named_if_there_is_just_one() {
        let request = |attestation: Option<Uuid>| -> SignRequest {
            serde_json::from_value(serde_json::json!({
                "submission": {"request_id": Uuid::from_u128(1), "policy": Uuid::from_u128(2), "digest_alg": "sha256",
                    "digest": vec![1; 32], "artifact_name": "tool", "format": "raw", "metadata": {}},
                "project": Uuid::from_u128(3), "requester": "build", "verified_claims": {}, "state": "rejected",
                "policy": {"id": Uuid::from_u128(2), "name": "release", "project": Uuid::from_u128(3), "key": Uuid::from_u128(4),
                    "purpose": "release", "claims": {}, "algorithms": ["rsa3072"], "timestamp": "disabled", "approval": null,
                    "gates": [], "attestation": attestation.is_some(), "attestation_key": attestation},
                "key": null, "output": null, "timestamp": null, "failure": "key_off", "approval": null, "window": null,
                "gate_results": [], "attestation": null, "principal": null
            }))
            .unwrap()
        };
        let says = |r: &SignRequest| {
            check_terminal_state(r.state, which_key(r), &[])
                .unwrap_err()
                .into_owned()
        };
        assert!(says(&request(None)).contains("rejected: signing key is disabled"));
        let either = says(&request(Some(Uuid::from_u128(5))));
        assert!(either.contains("signing key, or the key for its build record, is disabled"));
    }

    #[test]
    fn terminal_states_report_actionable_errors() {
        assert!(check_terminal_state(RequestState::Signed, None, &[]).is_ok());
        assert_eq!(
            check_terminal_state(RequestState::Rejected, None, &[]).unwrap_err(),
            "signing request was rejected"
        );
        assert_eq!(
            check_terminal_state(RequestState::Expired, None, &[]).unwrap_err(),
            "signing request expired before approval"
        );
        assert_eq!(
            check_terminal_state(RequestState::Failed, None, &[]).unwrap_err(),
            "signing request failed"
        );
        assert_eq!(
            check_terminal_state(RequestState::Signing, None, &[]).unwrap_err(),
            "signature response does not match request"
        );

        for (code, expected) in [
            ("approval_denied", "denied by an approver"),
            ("key_off", "signing key is disabled or retired"),
            ("either_key_off", "or the key for its build record"),
            ("key_binding", "policy key binding is invalid"),
            ("algorithm", "key algorithm is not permitted"),
            ("role", "lacks the Submitter role"),
            ("scope", "not scoped to this project and policy"),
            (
                "unknown_policy_or_project",
                "policy or project was not found",
            ),
            (
                "attestation_claims_required",
                "verified workload OIDC claims",
            ),
            (
                "credential_reissuance_required",
                "API token must be reissued",
            ),
            (
                "release_window_required_or_exhausted",
                "no open release window",
            ),
            (
                "policy_changed",
                "policy changed while the request was waiting",
            ),
            ("claim:ref", "verified claim 'ref' did not match policy"),
            (
                "claim:repository",
                "verified claim 'repository' did not match policy",
            ),
        ] {
            let err = check_terminal_state(RequestState::Rejected, Some(code), &[]).unwrap_err();
            assert!(err.contains(expected), "{code}: {err}");
            assert!(!err.chars().any(char::is_control), "{code}: {err:?}");
        }

        // Unsafe claim names and unknown failure codes are never echoed verbatim.
        for bad_claim in [
            "claim:",
            "claim:ref\nfake",
            "claim:\x1b[31mevil",
            "claim:has space",
            &format!("claim:{}", "a".repeat(65)),
        ] {
            let err =
                check_terminal_state(RequestState::Rejected, Some(bad_claim), &[]).unwrap_err();
            assert_eq!(
                err,
                "signing request was rejected: verified identity claims did not match policy"
            );
        }
        let secret_echo = "unknown_secret_token=brg_abc\x1b[31m";
        assert_eq!(
            check_terminal_state(RequestState::Rejected, Some(secret_echo), &[]).unwrap_err(),
            "signing request was rejected"
        );
        assert_eq!(
            check_terminal_state(RequestState::Failed, Some(secret_echo), &[]).unwrap_err(),
            "signing request failed"
        );

        // Gate failures include only validated failed gate names, never untrusted gate reason strings.
        let gates = vec![
            brigalow_core::gates::Result {
                gate: "malware".into(),
                passed: true,
                reason: "ok".into(),
            },
            brigalow_core::gates::Result {
                gate: "rebuild".into(),
                passed: false,
                reason: "secret_token=brg_leak\x1b[31m".into(),
            },
            brigalow_core::gates::Result {
                gate: "bad\ngate".into(),
                passed: false,
                reason: "ignored".into(),
            },
        ];
        let gate_err =
            check_terminal_state(RequestState::Rejected, Some("gate_failed"), &gates).unwrap_err();
        assert_eq!(
            gate_err,
            "signing request was rejected: required pre-sign check failed (rebuild)"
        );
        assert!(!gate_err.contains("brg_leak"));
        assert_eq!(
            check_terminal_state(RequestState::Rejected, Some("gate_failed"), &[]).unwrap_err(),
            "signing request was rejected: a required pre-sign check failed"
        );

        for (code, expected) in [
            (
                "signing_or_timestamp_failed",
                "signing backend, certificate validation, or required timestamp service failed",
            ),
            ("certificate_expired", "certificate has expired"),
            ("certificate_revoked", "has revoked the signing certificate"),
            ("revocation_unknown", "can't tell whether"),
            ("timestamp_unavailable", "timestamp service isn't available"),
            ("timestamp_untrusted", "its certificate has changed"),
            ("signing_outcome_unknown", "do not blindly resubmit"),
            ("gate_interrupted", "pre-sign check was interrupted"),
            ("key_off", "signing key is disabled or retired"),
            ("either_key_off", "or the key for its build record"),
            ("signing_unavailable", "signing service was unavailable"),
        ] {
            let err = check_terminal_state(RequestState::Failed, Some(code), &[]).unwrap_err();
            assert!(err.contains(expected), "{code}: {err}");
            assert!(!err.chars().any(char::is_control), "{code}: {err:?}");
        }
    }

    #[test]
    fn http_status_errors_are_actionable_per_step() {
        use reqwest::StatusCode;
        let cases = [
            (
                Step::LookupPolicy,
                StatusCode::FOUND,
                "HTTP 302",
                "redirects are not followed",
            ),
            (
                Step::Submit,
                StatusCode::BAD_REQUEST,
                "HTTP 400",
                "malformed request",
            ),
            (
                Step::LookupPolicy,
                StatusCode::UNAUTHORIZED,
                "HTTP 401",
                "BRIGALOW_TOKEN",
            ),
            (
                Step::PollStatus,
                StatusCode::UNAUTHORIZED,
                "HTTP 401",
                "do not resubmit",
            ),
            (
                Step::LookupPolicy,
                StatusCode::FORBIDDEN,
                "HTTP 403",
                "reading policy",
            ),
            (Step::Submit, StatusCode::FORBIDDEN, "HTTP 403", "audit log"),
            (
                Step::PollStatus,
                StatusCode::FORBIDDEN,
                "HTTP 403",
                "reading request status",
            ),
            (
                Step::LookupPolicy,
                StatusCode::NOT_FOUND,
                "HTTP 404",
                "policy not found",
            ),
            (
                Step::Submit,
                StatusCode::NOT_FOUND,
                "HTTP 404",
                "project or policy not found",
            ),
            (
                Step::PollStatus,
                StatusCode::NOT_FOUND,
                "HTTP 404",
                "signing request not found",
            ),
            (
                Step::Submit,
                StatusCode::CONFLICT,
                "HTTP 409",
                "request ID already exists",
            ),
            (
                Step::Submit,
                StatusCode::UNPROCESSABLE_ENTITY,
                "HTTP 422",
                "algorithm, format",
            ),
            (
                Step::Submit,
                StatusCode::TOO_MANY_REQUESTS,
                "HTTP 429",
                "wait before retrying",
            ),
            (
                Step::PollStatus,
                StatusCode::TOO_MANY_REQUESTS,
                "HTTP 429",
                "do not resubmit",
            ),
            (
                Step::Submit,
                StatusCode::BAD_GATEWAY,
                "HTTP 502",
                "signing or timestamping failed",
            ),
            (
                Step::LookupPolicy,
                StatusCode::BAD_GATEWAY,
                "HTTP 502",
                "gateway error",
            ),
            (
                Step::Submit,
                StatusCode::SERVICE_UNAVAILABLE,
                "HTTP 503",
                "server unavailable",
            ),
            (
                Step::Submit,
                StatusCode::INTERNAL_SERVER_ERROR,
                "HTTP 500",
                "run this again later with --request",
            ),
            (
                Step::LookupPolicy,
                StatusCode::GATEWAY_TIMEOUT,
                "HTTP 504",
                "looking up policy",
            ),
            (
                Step::Submit,
                StatusCode::IM_A_TEAPOT,
                "HTTP 418",
                "server rejected request",
            ),
        ];
        for (step, status, code, detail) in cases {
            let msg = http_status_error(step, status);
            assert!(msg.contains(code), "{step:?} {status}: {msg}");
            assert!(msg.contains(detail), "{step:?} {status}: {msg}");
            assert!(
                msg.contains("no signature written"),
                "{step:?} {status}: {msg}"
            );
            assert!(
                !msg.chars().any(char::is_control),
                "{step:?} {status}: {msg:?}"
            );
        }
    }

    #[test]
    fn transport_and_wait_timeout_errors_distinguish_cause() {
        assert!(transport_error(Step::LookupPolicy, true).contains("timed out"));
        assert!(transport_error(Step::LookupPolicy, false).contains("--ca-file"));
        assert!(transport_error(Step::Submit, true).contains("do not blindly resubmit"));
        assert!(transport_error(Step::Submit, false).contains("do not blindly resubmit"));
        assert!(transport_error(Step::PollStatus, true).contains("do not resubmit"));
        assert!(transport_error(Step::PollStatus, false).contains("do not resubmit"));

        assert!(
            wait_timeout_error(RequestState::AwaitingApproval).contains("approval still pending")
        );
        assert!(wait_timeout_error(RequestState::Gating).contains("pre-sign check still running"));
        assert!(wait_timeout_error(RequestState::Signing).contains("signing still in progress"));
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
