/// The version, as people know it. The documents and the tag have the same number.
pub const VERSION: &str = "1.90";
pub mod again;
pub mod approvals;
pub mod auth;
mod changes;
pub mod config;
mod confirm;
mod downloads;
pub mod feeds;
mod folders;
pub mod gates;
mod help;
pub mod intake;
pub mod keys;
mod log;
pub mod mail;
pub mod manage;
pub mod notifications;
mod outcome;
mod people;
pub mod portal;
pub mod rate_limit;
mod refusals;
mod register;
pub mod retention;
pub mod scanner;
pub mod secret;
pub mod settings;
mod siem;
pub mod signing;
pub mod threats;
#[cfg(test)]
mod ui_tests;
mod users;
pub mod web;
use axum::{
    extract::{DefaultBodyLimit, Path, State},
    http::{HeaderMap, StatusCode},
    middleware,
    routing::{delete, get, post},
    Json, Router,
};
use brigalow_store::Store;
use config::Mode;
use std::sync::Arc;
use uuid::Uuid;
#[derive(Clone)]
pub struct AppState {
    pub workers: signing::Workers,
    pub rate_limit: rate_limit::RateLimit,
    pub store: Store,
    pub mode: Mode,
    pub identity: Option<Arc<auth::Identity>>,
    pub keys: Option<keys::KeyService>,
    pub tsa: Option<brigalow_crypto::timestamp::Client>,
    pub notifications: notifications::Notifications,
    pub gates: gates::Gates,
    /// None unless the operator configures script intake; uploads are off by default.
    pub intake: Option<intake::Service>,
    pub portal: portal::Portal,
}
pub fn router(store: Store, mode: Mode) -> Router {
    application(AppState {
        workers: Default::default(),
        rate_limit: Default::default(),
        store,
        mode,
        identity: None,
        keys: None,
        tsa: None,
        notifications: Default::default(),
        gates: Default::default(),
        intake: None,
        portal: Default::default(),
    })
}
pub fn application(state: AppState) -> Router {
    let mut router = Router::new()
        .route("/healthz", get(health))
        .route("/livez", get(|| async { StatusCode::OK }));
    for (name, kind) in web::OBJECT_ROUTES {
        router = router.route(
            &format!("/v1/orgs/{{org}}/{name}/{{id}}"),
            get(
                move |State(state): State<AppState>,
                      Path((org, id)): Path<(Uuid, Uuid)>,
                      headers: HeaderMap| async move {
                    web::object(state, headers, org, id, kind).await
                },
            ),
        );
    }
    router = router.route(keys::CREATE, post(keys::generate));
    for (name, operation) in keys::MUTATIONS {
        router = router.route(
            &format!("/v1/orgs/{{org}}/keys/{{id}}/{name}"),
            post(
                move |State(state): State<AppState>,
                      Path((org, id)): Path<(Uuid, Uuid)>,
                      headers: HeaderMap,
                      Json(input): Json<keys::Input>| async move {
                    keys::mutate(state, org, id, headers, input, operation).await
                },
            ),
        );
    }
    for (kind, _, path) in signing::ROUTES {
        let method = match kind {
            signing::Route::CreatePolicy => post(signing::create_policy),
            signing::Route::LookupPolicy => get(signing::lookup_policy),
            signing::Route::Submit => post(signing::submit),
        };
        router = router.route(path, method);
    }
    for (kind, _, path) in approvals::ROUTES {
        router = router.route(
            path,
            match kind {
                approvals::Route::Decide => post(approvals::decide),
                approvals::Route::CreateWindow => post(approvals::create_window),
                approvals::Route::Window => get(approvals::window),
                approvals::Route::CloseWindow => post(approvals::close_window),
            },
        );
    }
    router
        .route("/", get(web::root))
        .route("/orgs/{org}/sign-in", get(web::sign_in))
        .route("/orgs/{org}/signed-out", get(web::signed_out))
        .route("/static/htmx.js", get(approvals::htmx))
        .route("/static/complete.js", get(approvals::complete_js))
        .route("/static/copy.js", get(help::copy_js))
        .route("/static/drafts.js", get(approvals::drafts_js))
        .route("/static/times.js", get(approvals::times_js))
        .route("/static/favicon.svg", get(approvals::favicon))
        .route("/static/ui-sdk.css", get(approvals::ui_css))
        .route("/static/app.css", get(approvals::app_css))
        .route("/static/fonts/{name}", get(approvals::font))
        .route("/static/organisation-logo", get(web::logo))
        .route("/orgs/{org}/audit", get(log::page))
        .route("/orgs/{org}/audit/export", get(log::export))
        .route("/orgs/{org}/signed", get(register::page))
        .route("/orgs/{org}/signed/export", get(register::export))
        .route("/orgs/{org}/signed/block-list", get(again::block_list))
        .route("/orgs/{org}/help", get(help::index_page))
        .route("/orgs/{org}/help/{topic}", get(help::topic_page))
        .route("/orgs/{org}/tools/Send-ForSigning.ps1", get(help::sender))
        .route("/orgs/{org}/siem", get(siem::page))
        .route("/orgs/{org}/siem/test", post(siem::test))
        .route("/orgs/{org}/threats", get(threats::page))
        .route("/orgs/{org}/email", get(mail::page))
        .route(
            "/orgs/{org}/retention",
            get(retention::page).post(retention::change),
        )
        .route("/orgs/{org}/email/test", post(mail::test))
        .route("/orgs/{org}/users", get(users::list))
        .route("/orgs/{org}/users/export", get(users::export))
        .route(
            "/orgs/{org}/users/{key}",
            get(users::page).post(users::change),
        )
        .route(
            "/orgs/{org}/keys",
            get(manage::keys_list).post(manage::create_key_form),
        )
        .route(
            "/orgs/{org}/keys/{id}",
            get(manage::key_page).post(manage::mutate_key_form),
        )
        .route(
            "/orgs/{org}/policies",
            get(manage::policies_list).post(manage::create_policy_form),
        )
        .route("/orgs/{org}/windows", post(manage::create_window_form))
        .route(
            "/orgs/{org}/windows/{id}/close",
            post(manage::close_window_form),
        )
        .route("/orgs/{org}/requests", get(approvals::queue))
        .route("/orgs/{org}/requests/{id}", get(approvals::page))
        .route("/orgs/{org}/requests/{id}/decisions", post(approvals::form))
        .route(
            "/orgs/{org}/requests/{id}/withdraw",
            post(approvals::withdraw),
        )
        // The same, from a script's own page, so that anyone who has to sign in first comes back to it.
        .route("/orgs/{org}/scripts/{id}/decisions", post(approvals::form))
        .route(
            "/orgs/{org}/scripts/{id}/withdraw",
            post(approvals::withdraw),
        )
        .route(web::TENANT_MUTATIONS[0].1, post(web::create_project))
        .route(web::TENANT_MUTATIONS[1].1, post(web::issue_token))
        .route(web::TENANT_MUTATIONS[2].1, delete(web::revoke_token))
        .route("/auth/{org}/{provider}/login", get(web::login))
        .route("/auth/{org}/{provider}/callback", get(web::callback))
        .route("/auth/{org}/{provider}/complete", post(web::complete))
        .route("/auth/{org}/{provider}/cli", post(web::cli))
        .route("/orgs/{org}", get(web::home))
        .route("/orgs/{org}/projects", post(web::project_form))
        .route("/orgs/{org}/projects/{id}", get(web::project_page))
        .route("/orgs/{org}/logout", post(web::logout))
        .layer(DefaultBodyLimit::max(65536))
        .merge(intake::routes())
        .merge(folders::routes())
        .layer(middleware::from_fn_with_state(
            state.clone(),
            confirm::first,
        ))
        .layer(middleware::from_fn(web::security))
        .with_state(state)
}
async fn health(State(state): State<AppState>) -> (StatusCode, Json<serde_json::Value>) {
    let signing_available = state.keys.is_some() && state.identity.is_some();
    let backend_healthy = if state.mode == Mode::Production {
        if let Some(keys) = state.keys.as_ref().filter(|_| signing_available) {
            let backend = keys.backend.clone();
            tokio::time::timeout(
                std::time::Duration::from_secs(2),
                tokio::task::spawn_blocking(move || !backend.is_lab() && backend.healthy()),
            )
            .await
            .is_ok_and(|result| result.unwrap_or(false))
        } else {
            false
        }
    } else {
        true
    };
    let healthy = state.store.healthy().await && backend_healthy;
    (
        if healthy {
            StatusCode::OK
        } else {
            StatusCode::SERVICE_UNAVAILABLE
        },
        Json(
            serde_json::json!({"status":if healthy{"ok"}else{"unavailable"},"mode":state.mode,"signing_available":signing_available && backend_healthy}),
        ),
    )
}
