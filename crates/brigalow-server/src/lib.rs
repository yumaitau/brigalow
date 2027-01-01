/// The version, as people know it. The documents and the tag have the same number.
pub const VERSION: &str = "1.121";
pub mod again;
pub mod approvals;
pub mod auth;
mod builds;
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
mod macro_words;
pub mod mail;
pub mod manage;
pub mod marking;
mod needs;
pub mod notifications;
mod outcome;
pub mod owners;
mod people;
pub mod portal;
pub mod rate_limit;
mod refusals;
mod register;
pub mod retention;
pub mod revocation;
pub mod routes;
pub mod scanner;
pub mod second;
pub mod secret;
pub mod sessions;
pub mod settings;
mod siem;
pub mod signing;
mod teams;
pub mod threats;
pub mod timestamps;
#[cfg(test)]
mod ui_tests;
mod users;
pub mod web;
#[cfg(test)]
mod whole;
use axum::{extract::State, http::StatusCode, middleware, Json, Router};
use brigalow_store::Store;
use config::Mode;
use std::sync::Arc;
#[derive(Clone)]
pub struct AppState {
    pub workers: signing::Workers,
    pub rate_limit: rate_limit::RateLimit,
    pub store: Store,
    pub mode: Mode,
    pub identity: Option<Arc<auth::Identity>>,
    pub keys: Option<keys::KeyService>,
    pub tsa: Option<timestamps::Services>,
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
    routes::router()
        .layer(middleware::from_fn_with_state(
            state.clone(),
            confirm::first,
        ))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            sessions::watch,
        ))
        .layer(middleware::from_fn(web::security))
        .with_state(state)
}
/// Answers requests until `stop`, then gives the ones under way a little longer. A client that sends half a request and goes
/// quiet would otherwise keep the server from stopping. The platform then kills it, before it can hand over its work.
pub async fn serve(
    listener: tokio::net::TcpListener,
    app: Router,
    stop: impl std::future::Future<Output = ()> + Send + 'static,
    patience: std::time::Duration,
) -> std::io::Result<()> {
    let asked = std::sync::Arc::new(tokio::sync::Notify::new());
    let told = asked.clone();
    let served = axum::serve(listener, app).with_graceful_shutdown(async move {
        stop.await;
        told.notify_one();
    });
    let long_enough = async {
        asked.notified().await;
        tokio::time::sleep(patience).await;
    };
    tokio::select! {
        done = served => done,
        () = long_enough => {
            tracing::warn!("stopping with a request still under way; whoever sent it has to send it again");
            Ok(())
        }
    }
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
    // Somebody turned these off where they're kept, and the rest of the site works. Only how many: anybody can read this.
    let off = state.keys.as_ref();
    let off = off.map_or(0, |k| k.backend.off_where_kept().len());
    let mut said = serde_json::json!({"status":if healthy{"ok"}else{"unavailable"},"mode":state.mode,"signing_available":signing_available && backend_healthy});
    if off > 0 {
        said["keys_off"] = off.into();
    }
    (
        if healthy {
            StatusCode::OK
        } else {
            StatusCode::SERVICE_UNAVAILABLE
        },
        Json(said),
    )
}
#[cfg(test)]
mod serving {
    use std::time::{Duration, Instant};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// How long the server takes to stop while a client has sent this much and says nothing more.
    async fn stops_after(sent: &str, patience: Duration) -> Duration {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let app =
            axum::Router::new().route("/", axum::routing::post(|body: String| async { body }));
        let (stop, told) = tokio::sync::oneshot::channel::<()>();
        let stop_when = async move {
            let _ = told.await;
        };
        let server = tokio::spawn(super::serve(listener, app, stop_when, patience));
        let mut client = tokio::net::TcpStream::connect(address).await.unwrap();
        client.write_all(sent.as_bytes()).await.unwrap();
        if sent.ends_with("done") {
            let mut answer = [0; 12];
            client.read_exact(&mut answer).await.unwrap();
            assert_eq!(&answer, b"HTTP/1.1 200");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        let start = Instant::now();
        stop.send(()).unwrap();
        server.await.unwrap().unwrap();
        start.elapsed()
    }
    #[tokio::test]
    async fn a_client_that_goes_quiet_cant_keep_the_server_from_stopping() {
        let patience = Duration::from_millis(400);
        let half = "POST / HTTP/1.1\r\nhost: a\r\ncontent-length: 100\r\n\r\nhalf";
        let took = tokio::time::timeout(Duration::from_secs(10), stops_after(half, patience));
        assert!(took.await.unwrap() >= patience);
        // Without one, it doesn't wait.
        let whole = "POST / HTTP/1.1\r\nhost: a\r\ncontent-length: 4\r\n\r\ndone";
        assert!(stops_after(whole, Duration::from_secs(60)).await < Duration::from_secs(5));
    }
}
