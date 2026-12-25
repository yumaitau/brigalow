//! Prometheus text-format operational telemetry.
//!
//! Two strictly separated surfaces:
//! 1. `GET /v1/orgs/{org}/metrics` — authenticated per-organisation metrics (requires `Action::Audit`,
//!    strictly tenant-isolated via Postgres RLS; never leaks secrets, user PII, or artifact names).
//! 2. `process_router(state)` (`GET /metrics` on optional operator-configured `metrics_bind`) —
//!    process-level SRE health and worker capacity only, zero tenant data.
use crate::{
    config::Mode,
    web::{self, Result, WebError},
    AppState,
};
use axum::{
    extract::{Path, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
    Router,
};
use brigalow_core::{
    keys::{KeyRecord, KeyState},
    policy::Policy,
    rbac::Action,
    windows::ReleaseWindow,
    Purpose,
};
use brigalow_store::signing::RequestCounts;
use std::fmt::Write;
use uuid::Uuid;

const PROMETHEUS_CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";
const THIRTY_DAYS_SECS: i64 = 30 * 86_400;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ProcessSnapshot {
    pub production: bool,
    pub database_healthy: bool,
    pub signing_backend_healthy: bool,
    pub tsa_configured: bool,
    pub workers_capacity: u32,
    pub workers_available: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct OrgSnapshot {
    pub process: ProcessSnapshot,
    pub keys_generated: usize,
    pub keys_certified: usize,
    pub keys_active: usize,
    pub keys_disabled: usize,
    pub keys_retired: usize,
    pub keys_expiring_30d: usize,
    pub keys_expired: usize,
    pub policies_release: usize,
    pub policies_test: usize,
    pub policies_intake: usize,
    pub policies_attestation: usize,
    pub windows_open: usize,
    pub requests: RequestCounts,
    pub audit_entries: i64,
    pub siem_feeds_total: usize,
    pub siem_feeds_failing: usize,
    pub mail_outbox_pending: i64,
}

fn gauge(out: &mut String, name: &str, help: &str, value: impl std::fmt::Display) {
    let _ = writeln!(out, "# HELP {name} {help}");
    let _ = writeln!(out, "# TYPE {name} gauge");
    let _ = writeln!(out, "{name} {value}");
}

pub(crate) fn render_process(snap: &ProcessSnapshot) -> String {
    let mut out = String::with_capacity(1024);
    gauge(&mut out, "brigalow_up", "Brigalow server is up.", 1);
    gauge(
        &mut out,
        "brigalow_mode_production",
        "1 when running in production mode, 0 in lab mode.",
        u8::from(snap.production),
    );
    gauge(
        &mut out,
        "brigalow_database_healthy",
        "1 when the database connection check succeeded.",
        u8::from(snap.database_healthy),
    );
    gauge(
        &mut out,
        "brigalow_signing_backend_healthy",
        "1 when the configured signing key backend reported healthy.",
        u8::from(snap.signing_backend_healthy),
    );
    gauge(
        &mut out,
        "brigalow_tsa_configured",
        "1 when an RFC 3161 timestamp authority client is configured.",
        u8::from(snap.tsa_configured),
    );
    gauge(
        &mut out,
        "brigalow_signing_workers_capacity",
        "Maximum concurrent signing/gate workers configured on this instance.",
        snap.workers_capacity,
    );
    gauge(
        &mut out,
        "brigalow_signing_workers_available",
        "Currently available signing/gate worker slots.",
        snap.workers_available,
    );
    out
}

pub(crate) fn render_org(snap: &OrgSnapshot) -> String {
    let mut out = render_process(&snap.process);

    let _ = writeln!(
        out,
        "# HELP brigalow_keys_total Signing keys in this organisation by lifecycle state."
    );
    let _ = writeln!(out, "# TYPE brigalow_keys_total gauge");
    let _ = writeln!(
        out,
        "brigalow_keys_total{{state=\"generated\"}} {}",
        snap.keys_generated
    );
    let _ = writeln!(
        out,
        "brigalow_keys_total{{state=\"certified\"}} {}",
        snap.keys_certified
    );
    let _ = writeln!(
        out,
        "brigalow_keys_total{{state=\"active\"}} {}",
        snap.keys_active
    );
    let _ = writeln!(
        out,
        "brigalow_keys_total{{state=\"disabled\"}} {}",
        snap.keys_disabled
    );
    let _ = writeln!(
        out,
        "brigalow_keys_total{{state=\"retired\"}} {}",
        snap.keys_retired
    );

    gauge(
        &mut out,
        "brigalow_keys_expiring_30d",
        "Active keys whose leaf certificate expires within 30 days (excluding already expired).",
        snap.keys_expiring_30d,
    );
    gauge(
        &mut out,
        "brigalow_keys_expired",
        "Active keys whose leaf certificate is already expired.",
        snap.keys_expired,
    );

    let _ = writeln!(
        out,
        "# HELP brigalow_policies_total Signing policies in this organisation by purpose."
    );
    let _ = writeln!(out, "# TYPE brigalow_policies_total gauge");
    let _ = writeln!(
        out,
        "brigalow_policies_total{{purpose=\"release\"}} {}",
        snap.policies_release
    );
    let _ = writeln!(
        out,
        "brigalow_policies_total{{purpose=\"test\"}} {}",
        snap.policies_test
    );
    let _ = writeln!(
        out,
        "brigalow_policies_total{{purpose=\"intake\"}} {}",
        snap.policies_intake
    );
    let _ = writeln!(
        out,
        "brigalow_policies_total{{purpose=\"attestation\"}} {}",
        snap.policies_attestation
    );

    gauge(
        &mut out,
        "brigalow_release_windows_open",
        "Currently open release windows in this organisation.",
        snap.windows_open,
    );

    let _ = writeln!(
        out,
        "# HELP brigalow_sign_requests_total Signing requests in this organisation by state."
    );
    let _ = writeln!(out, "# TYPE brigalow_sign_requests_total gauge");
    for state in [
        "awaiting_approval",
        "gating",
        "signing",
        "signed",
        "rejected",
        "expired",
        "failed",
    ] {
        let count = snap.requests.by_state.get(state).copied().unwrap_or(0);
        let _ = writeln!(
            out,
            "brigalow_sign_requests_total{{state=\"{state}\"}} {count}"
        );
    }

    gauge(
        &mut out,
        "brigalow_signed_sboms_total",
        "Signed releases in this organisation with a DSSE-signed SBOM attestation.",
        snap.requests.signed_with_sbom,
    );
    gauge(
        &mut out,
        "brigalow_audit_entries_total",
        "Total tamper-evident audit log entries recorded for this organisation.",
        snap.audit_entries,
    );
    gauge(
        &mut out,
        "brigalow_siem_feeds_total",
        "Configured SIEM audit feeds for this organisation.",
        snap.siem_feeds_total,
    );
    gauge(
        &mut out,
        "brigalow_siem_feeds_failing",
        "SIEM audit feeds currently failing delivery for this organisation.",
        snap.siem_feeds_failing,
    );
    gauge(
        &mut out,
        "brigalow_mail_outbox_pending",
        "Unsent notification emails currently queued for this organisation.",
        snap.mail_outbox_pending,
    );
    out
}

pub(crate) struct OrgMetricsInput<'a> {
    pub process: ProcessSnapshot,
    pub keys: &'a [KeyRecord],
    pub policies: &'a [Policy],
    pub windows: &'a [ReleaseWindow],
    pub requests: RequestCounts,
    pub audit_entries: i64,
    pub siem_feeds_total: usize,
    pub siem_feeds_failing: usize,
    pub mail_outbox_pending: i64,
    pub now: i64,
}

pub(crate) fn summarize_org(input: OrgMetricsInput<'_>) -> OrgSnapshot {
    let mut snap = OrgSnapshot {
        process: input.process,
        requests: input.requests,
        audit_entries: input.audit_entries,
        siem_feeds_total: input.siem_feeds_total,
        siem_feeds_failing: input.siem_feeds_failing,
        mail_outbox_pending: input.mail_outbox_pending,
        ..Default::default()
    };

    for key in input.keys {
        match key.state {
            KeyState::Generated => snap.keys_generated += 1,
            KeyState::Certified => snap.keys_certified += 1,
            KeyState::Active => {
                snap.keys_active += 1;
                if let Some(leaf) = brigalow_crypto::certificates::inspect_chain(&key.chain)
                    .into_iter()
                    .next()
                {
                    if leaf.not_after <= input.now {
                        snap.keys_expired += 1;
                    } else if leaf.not_after - input.now <= THIRTY_DAYS_SECS {
                        snap.keys_expiring_30d += 1;
                    }
                }
            }
            KeyState::Disabled => snap.keys_disabled += 1,
            KeyState::Retired => snap.keys_retired += 1,
        }
    }

    for pol in input.policies {
        match pol.purpose {
            Purpose::Release => snap.policies_release += 1,
            Purpose::Test => snap.policies_test += 1,
            Purpose::Intake => snap.policies_intake += 1,
            Purpose::Attestation => snap.policies_attestation += 1,
        }
    }

    snap.windows_open = input
        .windows
        .iter()
        .filter(|w| !w.closed && input.now >= w.starts_at && input.now <= w.ends_at)
        .count();

    snap
}

async fn process_snapshot(state: &AppState) -> ProcessSnapshot {
    ProcessSnapshot {
        production: state.mode == Mode::Production,
        database_healthy: state.store.healthy().await,
        signing_backend_healthy: crate::backend_healthy(state).await,
        tsa_configured: state.tsa.is_some(),
        workers_capacity: state.workers.capacity(),
        workers_available: state.workers.available(),
    }
}

fn text_response(body: String) -> Response {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, PROMETHEUS_CONTENT_TYPE)],
        body,
    )
        .into_response()
}

/// Authenticated per-organisation Prometheus exposition (`GET /v1/orgs/{org}/metrics`).
pub async fn org_metrics(
    State(state): State<AppState>,
    Path(org): Path<Uuid>,
    headers: HeaderMap,
) -> Result<Response> {
    let principal = web::authenticate(&state, &headers, org, None, false).await?;
    if !principal.allows(Action::Audit) {
        return Err(WebError(StatusCode::FORBIDDEN));
    }

    let tenant = state.store.tenant(org);
    let process = process_snapshot(&state).await;
    let keys = tenant.keys().await?;
    let policies = tenant.policies().await?;
    let windows = tenant.windows().await?;
    let requests = tenant.request_counts().await?;
    let audit_entries = tenant.last_entry().await?;
    let mail_status = tenant.mail_status().await?;

    let mut siem_feeds_total = 0usize;
    let mut siem_feeds_failing = 0usize;
    for feed in state.portal.feeds.iter().filter(|f| f.org == org) {
        siem_feeds_total += 1;
        if tenant.feed(&feed.name).await?.failing_since.is_some() {
            siem_feeds_failing += 1;
        }
    }

    let snap = summarize_org(OrgMetricsInput {
        process,
        keys: &keys,
        policies: &policies,
        windows: &windows,
        requests,
        audit_entries,
        siem_feeds_total,
        siem_feeds_failing,
        mail_outbox_pending: mail_status.waiting,
        now: crate::auth::now(),
    });
    Ok(text_response(render_org(&snap)))
}

async fn process_metrics(State(state): State<AppState>) -> Response {
    let snap = process_snapshot(&state).await;
    text_response(render_process(&snap))
}

/// Optional internal-only Prometheus router for `metrics_bind` (process health only, zero tenant data).
pub fn process_router(state: AppState) -> Router {
    Router::new()
        .route("/metrics", get(process_metrics))
        .with_state(state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use brigalow_core::{
        keys::{Algorithm, Key},
        policy::Timestamp,
        TrustTier,
    };
    use std::collections::BTreeMap;

    #[test]
    fn renders_valid_prometheus_exposition_for_process_and_org() {
        let now = 1_766_620_800i64;
        let org_key = KeyRecord {
            key: Key {
                id: Uuid::from_u128(1),
                algorithm: Algorithm::Rsa3072,
                purpose: Purpose::Release,
            },
            project: Uuid::from_u128(2),
            backend: "aws-kms".into(),
            state: KeyState::Active,
            offline: true,
            trust: TrustTier::Private,
            anchor: Some("Root CA".into()),
            public_key: vec![1, 2, 3],
            chain: vec![],
            profile_ekus: vec![],
            revision: 1,
        };
        let generated_key = KeyRecord {
            state: KeyState::Generated,
            ..org_key.clone()
        };
        let policy = Policy {
            id: Uuid::from_u128(3),
            name: "prod".into(),
            project: Uuid::from_u128(2),
            key: org_key.key.id,
            purpose: Purpose::Release,
            claims: BTreeMap::new(),
            algorithms: vec![Algorithm::Rsa3072],
            timestamp: Timestamp::Disabled,
            approval: None,
            gates: vec![],
            attestation: true,
            attestation_key: None,
        };
        let open_window = ReleaseWindow {
            id: Uuid::from_u128(4),
            key: org_key.key.id,
            project: Uuid::from_u128(2),
            name: "w1".into(),
            starts_at: now - 60,
            ends_at: now + 3600,
            cap: Some(5),
            used: 1,
            closed: false,
        };
        let closed_window = ReleaseWindow {
            closed: true,
            ..open_window.clone()
        };
        let requests = RequestCounts {
            by_state: BTreeMap::from([("signed".into(), 7), ("awaiting_approval".into(), 2)]),
            signed_with_sbom: 4,
        };
        let snap = summarize_org(OrgMetricsInput {
            process: ProcessSnapshot {
                production: true,
                database_healthy: true,
                signing_backend_healthy: true,
                tsa_configured: true,
                workers_capacity: 8,
                workers_available: 6,
            },
            keys: &[org_key, generated_key],
            policies: &[policy],
            windows: &[open_window, closed_window],
            requests,
            audit_entries: 42,
            siem_feeds_total: 2,
            siem_feeds_failing: 1,
            mail_outbox_pending: 3,
            now,
        });
        let text = render_org(&snap);
        for expected in [
            "# TYPE brigalow_up gauge\nbrigalow_up 1\n",
            "brigalow_mode_production 1\n",
            "brigalow_signing_backend_healthy 1\n",
            "brigalow_signing_workers_capacity 8\n",
            "brigalow_signing_workers_available 6\n",
            "brigalow_keys_total{state=\"active\"} 1\n",
            "brigalow_keys_total{state=\"generated\"} 1\n",
            "brigalow_policies_total{purpose=\"release\"} 1\n",
            "brigalow_release_windows_open 1\n",
            "brigalow_sign_requests_total{state=\"signed\"} 7\n",
            "brigalow_sign_requests_total{state=\"awaiting_approval\"} 2\n",
            "brigalow_sign_requests_total{state=\"failed\"} 0\n",
            "brigalow_signed_sboms_total 4\n",
            "brigalow_audit_entries_total 42\n",
            "brigalow_siem_feeds_total 2\n",
            "brigalow_siem_feeds_failing 1\n",
            "brigalow_mail_outbox_pending 3\n",
        ] {
            assert!(text.contains(expected), "missing {expected:?} in:\n{text}");
        }
        // Process-only output contains zero tenant counters.
        let proc_text = render_process(&snap.process);
        assert!(proc_text.contains("brigalow_up 1\n"));
        assert!(!proc_text.contains("brigalow_keys_total"));
        assert!(!proc_text.contains("brigalow_audit_entries_total"));
    }
}
