use brigalow_server::{
    application,
    auth::{Identity, IdentityConfig},
    config::{Config, Mode},
    AppState,
};
use brigalow_store::{within, Store, PATIENCE};
use tracing_subscriber::{filter::Targets, layer::SubscriberExt, util::SubscriberInitExt};

async fn run() -> Result<(), &'static str> {
    let config = Config::load().map_err(|error| {
        tracing::error!(%error, "configuration rejected");
        "invalid configuration"
    })?;
    config
        .require_server(std::env::var_os("BRIGALOW_IDENTITY_FILE").is_some())
        .map_err(|error| {
            tracing::error!(%error, "server configuration rejected");
            "invalid server configuration"
        })?;
    let identity = match std::env::var("BRIGALOW_IDENTITY_FILE") {
        Ok(path) => {
            use std::io::Read as _;
            let file =
                std::fs::File::open(path).map_err(|_| "cannot read identity configuration")?;
            let mut bytes = Vec::new();
            file.take(1_048_577)
                .read_to_end(&mut bytes)
                .map_err(|_| "cannot read identity configuration")?;
            if bytes.len() > 1_048_576 {
                return Err("invalid identity configuration");
            }
            let settings: IdentityConfig = serde_json::from_slice(&bytes).map_err(|error| {
                // Not the parser's own words, which can repeat what's in the file.
                tracing::error!(line = error.line(), "identity configuration rejected: check the spelling, commas and kind of value at this line and the one above, and that nothing is missing from the part that ends here");
                "invalid identity configuration"
            })?;
            let identity = Identity::new(settings, config.mode).map_err(|why| {
                tracing::error!(%why, "identity configuration rejected");
                "invalid identity configuration"
            })?;
            Some(identity)
        }
        Err(std::env::VarError::NotPresent) => None,
        Err(_) => return Err("invalid identity configuration path"),
    };
    if config.mode == Mode::Production
        && identity
            .as_ref()
            .is_none_or(|id| id.config.authorities.is_empty())
    {
        return Err("production server requires at least one identity authority");
    }
    let config = std::sync::Arc::new(config);
    let backend_config = config.clone();
    let backend = tokio::task::spawn_blocking(move || backend_config.key_backend())
        .await
        .map_err(|_| "key backend startup failed")?;
    let keys = backend
        .map_err(|e| {
            tracing::error!(error=%e,"key backend startup rejected");
            "key backend startup failed"
        })?
        .map(|backend| -> Result<_, &'static str> {
            let anchors = config
                .trust_anchors
                .iter()
                .map(|path| {
                    if path.name.is_empty()
                        || path.name.len() > 200
                        || !matches!(
                            path.tier,
                            brigalow_core::TrustTier::Private
                                | brigalow_core::TrustTier::ExternalCa
                        )
                    {
                        return Err("invalid trust anchor configuration");
                    }
                    let bytes = brigalow_server::config::pem_file(&path.file)
                        .map_err(|_| "cannot read trust anchor")?;
                    let der = brigalow_server::config::certificate_der(bytes)
                        .map_err(|_| "invalid trust anchor")?;
                    Ok(brigalow_server::keys::Anchor {
                        name: path.name.clone(),
                        tier: path.tier,
                        der,
                    })
                })
                .collect::<Result<Vec<_>, _>>()?;
            Ok(brigalow_server::keys::KeyService {
                backend,
                id: config.backend_id.clone(),
                anchors,
            })
        })
        .transpose()?;
    let tsa = config.timestamps().map_err(|(service, error)| {
        tracing::error!(service, %error, "timestamp service configuration rejected; the first one in the file is service 1");
        "invalid TSA configuration"
    })?;
    let gates = brigalow_server::gates::Gates::new(&config.gates)?;
    // Signing in to Key Vault uses a blocking client, which can't be made on an async thread.
    let webhooks = config.notifications.clone();
    let notifications = tokio::task::spawn_blocking(move || {
        brigalow_server::notifications::Notifications::new(&webhooks)
    })
    .await
    .map_err(|_| "webhook startup failed")??;
    let portal_config = config.clone();
    let site = identity.as_ref().map(|i| i.config.public_url.clone());
    let portal = tokio::task::spawn_blocking(move || {
        let mut portal = brigalow_server::portal::Portal::new(
            portal_config.support.clone(),
            portal_config.logo_file.as_deref(),
            &portal_config.siem,
        )?;
        portal.threats = brigalow_server::threats::build(&portal_config.threat_feeds)?;
        portal.mail = brigalow_server::mail::build(&portal_config.email, site.as_deref())?;
        portal.lock = portal_config.session.lock()?;
        portal.marking = portal_config.information.marking;
        portal.second_person = portal_config.changes.second_person;
        portal.revocation = brigalow_server::revocation::Lists::new(&portal_config.revocation)?;
        if portal.revocation.is_some() && portal_config.trust_anchors.is_empty() {
            return Err("revocation lists need trust_anchors, to know whose lists they are");
        }
        portal.address = portal_config.client_address.clone();
        if portal.address.as_ref().is_some_and(|a| !a.valid()) {
            return Err("client_address needs the name of a header, and from 1 to 5 proxies");
        }
        Ok::<_, &'static str>(portal)
    })
    .await
    .map_err(|_| "site settings startup failed")??;
    let intake_config = config.clone();
    let intake = tokio::task::spawn_blocking(move || intake_config.script_intake())
        .await
        .map_err(|_| "script intake startup failed")?
        .map_err(|e| {
            tracing::error!(error=%e, "script intake configuration rejected");
            "script intake startup failed"
        })?;
    config.check_database_ca().map_err(|error| {
        tracing::error!(%error, "configuration rejected");
        "invalid configuration"
    })?;
    let store = Store::connect(config.database_options()).await.map_err(|error| {
        use brigalow_store::Error;
        let why = match error {
            Error::Unreachable => "it can't be reached, is out of connections, or its certificate isn't trusted: check its address and port, db_ca_file, and that it's running",
            Error::UnsafeRole => "this is the wrong login: use the limited one made for the website, which has to be a member of brigalow_app and can't be an owner or administrator",
            _ => "it refused: check db_name, the user name and password, that db_port is the database's, and that brigalow-admin migrate has been run for this version",
        };
        tracing::error!(?config, why, "database startup failed");
        "database startup failed"
    })?;
    let listener = tokio::net::TcpListener::bind(config.bind)
        .await
        .map_err(|_| {
            tracing::error!(?config, "listener startup failed");
            "listener startup failed"
        })?;
    if config.mode == Mode::Lab {
        tracing::warn!("LAB MODE: test use only; release signing unavailable");
    }
    tracing::info!(address = %listener.local_addr().map_err(|_| "cannot inspect listener")?, mode = ?config.mode, "server listening");
    let app = AppState {
        workers: Default::default(),
        rate_limit: config.rate_limit,
        store: store.clone(),
        mode: config.mode,
        identity: identity.clone(),
        keys,
        tsa,
        notifications,
        gates,
        intake,
        portal,
    };
    let mut background: Vec<_> = app
        .portal
        .feeds
        .iter()
        .map(|feed| tokio::spawn(brigalow_server::feeds::run(store.clone(), feed.clone())))
        .collect();
    let watched: std::collections::BTreeSet<_> = app.portal.threats.iter().map(|f| f.org).collect();
    let most = std::time::Duration::from_secs(20);
    brigalow_server::threats::first_look(&store, &app.portal.threats, most).await;
    background.extend(watched.into_iter().map(|org| {
        let feeds = brigalow_server::threats::of(&app.portal.threats, org);
        tokio::spawn(brigalow_server::threats::run(store.clone(), org, feeds))
    }));
    background.extend(
        app.portal
            .mail
            .iter()
            .map(|mailer| tokio::spawn(brigalow_server::mail::run(app.clone(), mailer.clone()))),
    );
    background.push(tokio::spawn(brigalow_server::settings::note(app.clone())));
    background.push(tokio::spawn(brigalow_server::teams::check(app.clone())));
    if app.portal.revocation.is_some() {
        let authorities = identity.iter().flat_map(|i| &i.config.authorities);
        let orgs: std::collections::BTreeSet<_> = authorities.map(|a| a.org_id).collect();
        let orgs = orgs.into_iter().collect();
        background.push(tokio::spawn(brigalow_server::revocation::watch(
            app.clone(),
            orgs,
        )));
    }
    let signed_in = identity.iter().flat_map(|i| &i.config.authorities);
    let told: std::collections::BTreeSet<_> = app
        .notifications
        .orgs()
        .chain(signed_in.map(|a| a.org_id))
        .collect();
    background.extend(
        told.into_iter()
            .map(|org| tokio::spawn(app.notifications.clone().run(store.clone(), org))),
    );
    let maintenance_task = identity.as_ref().map(|identity| {
        let mut orgs: Vec<_> = identity
            .config
            .authorities
            .iter()
            .map(|a| a.org_id)
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect();
        let state = app.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(1));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut look_for_old_files = std::time::Instant::now();
            let mut say_whats_in_hand = std::time::Instant::now();
            // One task does all of this, so nothing in it may wait for ever.
            loop {
                interval.tick().await;
                let now = std::time::Instant::now();
                let looking = look_for_old_files <= now;
                if looking {
                    look_for_old_files = now + std::time::Duration::from_secs(60);
                }
                let saying = say_whats_in_hand <= now;
                if saying {
                    say_whats_in_hand = now + std::time::Duration::from_secs(20);
                }
                if !orgs.is_empty() {
                    orgs.rotate_left(1);
                }
                for org in &orgs {
                    let tenant = state.store.whole(*org, brigalow_store::Why::Sweeping);
                    if let Err(why) = within(PATIENCE, brigalow_server::signing::recover_jobs(&state, *org)).await {
                        tracing::warn!(%why, "signing queue unavailable");
                    }
                    if let Err(why) = within(PATIENCE, tenant.prune_rate_limits()).await {
                        tracing::warn!(%why, "rate limit cleanup failed");
                    }
                    let working = state.intake.as_ref().map(|s| s.working());
                    let working = working.unwrap_or_default();
                    if let Err(why) = within(PATIENCE, tenant.expire_intakes(&working)).await {
                        tracing::warn!(%why, "script intake maintenance failed");
                    }
                    if saying {
                        if let Err(why) = within(PATIENCE, brigalow_server::intake::resume(&state, *org)).await {
                            tracing::warn!(%why, "couldn't look for interrupted checks; will retry");
                        }
                    }
                    if looking {
                        if let Err(why) = within(PATIENCE, tenant.forget_old_sessions()).await {
                            tracing::warn!(%why, "clearing old sign-in sessions failed; will retry");
                        }
                        match within(PATIENCE, tenant.delete_expired_files()).await {
                            Ok(0) => {}
                            // There may be more, so look again straight away.
                            Ok(_) => look_for_old_files = now,
                            Err(why) => tracing::warn!(%why, "deleting old files failed; will retry"),
                        }
                    }
                    if saying {
                        if let Err(why) = within(PATIENCE, brigalow_server::manage::close_unsignable(&state, &tenant, brigalow_server::auth::now())).await {
                            tracing::warn!(%why, "couldn't close requests whose key has ended; will retry");
                        }
                    }
                    match within(PATIENCE, tenant.expire_requests()).await {
                        Ok(expired) => {
                            for request in &expired {
                                state.notifications.finished(&state.store, request);
                            }
                        }
                        Err(why) => tracing::warn!(%why, "approval expiry maintenance failed"),
                    }
                }
            }
        })
    });
    let checked: std::collections::BTreeSet<_> = app
        .intake
        .iter()
        .flat_map(|s| s.bindings.iter().map(|b| b.org))
        .collect();
    background.extend(checked.into_iter().flat_map(|org| {
        [
            tokio::spawn(brigalow_server::again::run(app.clone(), org)),
            tokio::spawn(brigalow_server::owners::run(app.clone(), org)),
        ]
    }));
    if app.intake.is_some() {
        let state = app.clone();
        background.push(tokio::spawn(async move {
            let mut every = tokio::time::interval(std::time::Duration::from_secs(600));
            loop {
                every.tick().await;
                brigalow_server::intake::sweep(&state).await;
            }
        }));
    }
    let stopping = app.clone();
    let workers = app.workers.clone();
    let result =
        brigalow_server::serve(listener, application(app), shutdown(), PATIENCE_AT_END).await;
    if let Some(task) = maintenance_task {
        task.abort();
        let _ = task.await;
    }
    for task in background {
        task.abort();
        let _ = task.await;
    }
    // Whatever isn't handed over in time is picked up by the next server two minutes later.
    let handed_over = brigalow_server::intake::let_go(&stopping);
    let _ = tokio::time::timeout(std::time::Duration::from_secs(5), handed_over).await;
    workers.drain().await;
    // It waits for every connection to be handed back. One that's gone quiet isn't until there's a new one to swap it for.
    let _ = tokio::time::timeout(std::time::Duration::from_secs(5), store.close()).await;
    result.map_err(|_| "HTTP server stopped unexpectedly")
}
/// How long requests that are under way may still take once the server's told to stop.
const PATIENCE_AT_END: std::time::Duration = std::time::Duration::from_secs(8);
async fn shutdown() {
    #[cfg(unix)]
    {
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                .expect("install SIGTERM handler");
        tokio::select! { _ = tokio::signal::ctrl_c() => {}, _ = terminate.recv() => {} }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
/// Fixed application-only log targets: RUST_LOG cannot enable credential-bearing dependency logs.
fn logged() -> Targets {
    Targets::new()
        .with_target("brigalow_server", tracing::Level::INFO)
        // What happens to the connection to the HSM.
        .with_target("brigalow_crypto", tracing::Level::INFO)
}
#[tokio::main]
async fn main() -> std::process::ExitCode {
    tracing_subscriber::registry()
        .with(
            tracing_subscriber::fmt::layer()
                .with_ansi(false)
                .with_writer(std::io::stderr),
        )
        .with(logged())
        .init();
    match run().await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            tracing::error!(error, "server stopped");
            std::process::ExitCode::FAILURE
        }
    }
}
#[cfg(test)]
mod tests {
    /// AT-KEY-12: the log says when the HSM is away, and libraries still can't write to it.
    #[test]
    fn only_our_own_parts_write_to_the_log() {
        let writes = |target| super::logged().would_enable(target, &tracing::Level::ERROR);
        assert!(writes("brigalow_server::signing"));
        assert!(writes("brigalow_crypto::pkcs11::connection"));
        assert!(!writes("cryptoki::session") && !writes("sqlx") && !writes("hyper"));
    }
}
