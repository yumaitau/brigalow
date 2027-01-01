//! Records pipelines Brigalow turned away, when it can tell which one it was. A token nobody issued
//! could be from anyone, so it's refused without a record. The store limits how many are kept.
use crate::{auth, web::Result, AppState};
use axum::http::{header, HeaderMap};
use uuid::Uuid;

pub(crate) async fn record(state: &AppState, headers: &HeaderMap, org: Uuid) -> Result<()> {
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "));
    let Some(token) = token else { return Ok(()) };
    let tenant = state.store.whole(org, brigalow_store::Why::WhoIsAsking);
    let (actor, subject, details) = if let Some(token) = token.strip_prefix("brg_") {
        let secret = token.split_once('.').map(|(_, secret)| secret);
        let Some(secret) = secret.filter(|s| s.len() <= 128) else {
            return Ok(());
        };
        let Some((id, actor, reason)) = tenant.refused_token(&auth::hash(secret)).await? else {
            return Ok(());
        };
        let details = serde_json::json!({ "reason": reason });
        (actor, id.to_string(), details)
    } else {
        let Some(identity) = &state.identity else {
            return Ok(());
        };
        let Some(refusal) = identity.refusal(org, token).await else {
            return Ok(());
        };
        let mut details = serde_json::json!({ "reason": refusal.reason });
        if !refusal.claims.is_empty() {
            details["claims"] = serde_json::json!(refusal.claims);
        }
        if let Some(run) = refusal.run {
            details["run_id"] = run.into();
        }
        (refusal.actor, "identity".into(), details)
    };
    // Two workflows on one branch have the same name, so what didn't match counts too. The run doesn't:
    // a pipeline that keeps trying would fill the log.
    let key =
        auth::hash(&serde_json::json!([actor, details["reason"], details["claims"]]).to_string());
    if tenant.take_refusal_slot(&key, &actor).await? {
        tenant
            .record(&actor, "pipeline.refused", &subject, details)
            .await?;
    }
    Ok(())
}
