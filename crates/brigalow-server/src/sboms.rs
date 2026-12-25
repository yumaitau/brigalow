//! Post-release SBOM component and dependency lookup across signed releases.
use crate::{
    web::{self, Result, Shell, WebError},
    AppState,
};
use askama::Template;
use axum::{
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::Html,
    Json,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use brigalow_core::{
    policy::SignRequest,
    rbac::Action,
    sbom::{self, Component},
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Deserialize, Default)]
pub struct SearchQuery {
    #[serde(default)]
    pub q: String,
    #[serde(default)]
    pub version: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SbomReleaseHit {
    pub request_id: Uuid,
    pub artifact_name: String,
    pub sha256: String,
    pub sha256_short: String,
    pub policy_name: String,
    pub repository: String,
    pub commit_short: String,
    pub format_label: String,
    pub total_components: usize,
    pub matched_components: Vec<Component>,
}

#[derive(Template)]
#[template(path = "sboms.html")]
pub(crate) struct SbomsTemplate {
    pub shell: Shell,
    pub query: String,
    pub version: String,
    pub filtering: bool,
    pub total_sboms: usize,
    pub total_components_indexed: usize,
    pub hits: Vec<SbomReleaseHit>,
}

fn decode_sbom_predicate(envelope: &serde_json::Value) -> Option<serde_json::Value> {
    let payload_b64 = envelope.get("payload")?.as_str()?;
    let bytes = STANDARD.decode(payload_b64).ok()?;
    let statement: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    statement.get("predicate").cloned()
}

pub(crate) fn search_releases(
    requests: &[SignRequest],
    query: &str,
    version: &str,
) -> (usize, usize, Vec<SbomReleaseHit>) {
    let q = query.trim();
    let v = version.trim();
    let filtering = !q.is_empty() || !v.is_empty();
    let version_opt = (!v.is_empty()).then_some(v);

    let mut total_sboms = 0usize;
    let mut total_components_indexed = 0usize;
    let mut hits = Vec::new();

    for req in requests {
        let Some(envelope) = req.sbom_attestation.as_ref() else {
            continue;
        };
        let Some(predicate) = decode_sbom_predicate(envelope) else {
            continue;
        };
        let Ok(summary) = sbom::validate(&predicate) else {
            continue;
        };
        total_sboms += 1;
        let all_comps = sbom::components(&predicate);
        total_components_indexed += all_comps.len();

        let matched: Vec<Component> = if filtering {
            all_comps
                .iter()
                .filter(|c| sbom::matches_component(c, q, version_opt))
                .take(25)
                .cloned()
                .collect()
        } else {
            all_comps.iter().take(6).cloned().collect()
        };

        if filtering && matched.is_empty() {
            continue;
        }

        let sha256: String = req
            .submission
            .digest
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let sha256_short = sha256.chars().take(12).collect();
        let policy_name = req
            .policy
            .as_ref()
            .map(|p| p.name.clone())
            .unwrap_or_else(|| "Unknown".into());
        let repository = req
            .verified_claims
            .get("repository")
            .cloned()
            .unwrap_or_else(|| "—".into());
        let commit_short = req
            .verified_claims
            .get("sha")
            .map(|s| s.chars().take(10).collect())
            .unwrap_or_else(|| "—".into());
        let format_label = summary.format_label();

        hits.push(SbomReleaseHit {
            request_id: req.submission.request_id,
            artifact_name: req.submission.artifact_name.clone(),
            sha256,
            sha256_short,
            policy_name,
            repository,
            commit_short,
            format_label,
            total_components: all_comps.len(),
            matched_components: matched,
        });
    }

    (total_sboms, total_components_indexed, hits)
}

pub async fn page(
    State(state): State<AppState>,
    Path(org): Path<Uuid>,
    Query(params): Query<SearchQuery>,
    headers: HeaderMap,
) -> Result<Html<String>> {
    let credential = web::session(&state, &headers, org).await?;
    if !credential.principal.allows(Action::Read) {
        return Err(WebError(StatusCode::FORBIDDEN));
    }
    let query = params.q.chars().take(120).collect::<String>();
    let version = params.version.chars().take(64).collect::<String>();
    let filtering = !query.trim().is_empty() || !version.trim().is_empty();
    let requests = state.store.tenant(org).signed_sbom_requests(250).await?;
    let (total_sboms, total_components_indexed, hits) =
        search_releases(&requests, &query, &version);
    let shell = Shell::load(&state, org, &credential, "sboms").await?;
    SbomsTemplate {
        shell,
        query,
        version,
        filtering,
        total_sboms,
        total_components_indexed,
        hits,
    }
    .render()
    .map(Html)
    .map_err(|_| WebError(StatusCode::INTERNAL_SERVER_ERROR))
}

pub async fn api_search(
    State(state): State<AppState>,
    Path(org): Path<Uuid>,
    Query(params): Query<SearchQuery>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>> {
    let principal = web::authenticate(&state, &headers, org, None, false).await?;
    if !principal.allows(Action::Read) {
        return Err(WebError(StatusCode::FORBIDDEN));
    }
    let query = params.q.chars().take(120).collect::<String>();
    let version = params.version.chars().take(64).collect::<String>();
    let requests = state.store.tenant(org).signed_sbom_requests(250).await?;
    let (total_sboms, total_components_indexed, hits) =
        search_releases(&requests, &query, &version);
    Ok(Json(serde_json::json!({
        "query": query.trim(),
        "version": version.trim(),
        "total_sboms": total_sboms,
        "total_components_indexed": total_components_indexed,
        "matched_releases": hits.len(),
        "releases": hits,
    })))
}
