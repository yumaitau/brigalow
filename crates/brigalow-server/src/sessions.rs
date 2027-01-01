//! Locks a session that nobody is using, signs people out of their sign-in service as well, and writes down where
//! requests come from and which ones were refused.
use crate::{
    auth,
    web::{self, Result},
    AppState,
};
use axum::{
    extract::{MatchedPath, Path, Request, State},
    http::{header, HeaderMap, StatusCode},
    middleware::Next,
    response::Response,
};
use brigalow_store::Why;
use serde::Deserialize;
use std::net::IpAddr;
use uuid::Uuid;

/// What the ISM asks for at most (ism-0428).
pub const LONGEST: i64 = 15 * 60;

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// None means that a session only ends after an hour, as it did before version 1.109.
    pub lock_after_minutes: Option<i64>,
}
impl Config {
    pub fn lock(&self) -> std::result::Result<Option<i64>, &'static str> {
        match self.lock_after_minutes {
            None => Ok(None),
            Some(minutes @ 1..=60) => Ok(Some(minutes * 60)),
            Some(_) => Err("lock_after_minutes has to be from 1 to 60"),
        }
    }
}
/// Which header has the address of whoever sent a request, and how many of our own servers add to it. Without this nobody's
/// address is recorded: a header that nothing of ours writes could say anything.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientAddress {
    pub header: String,
    #[serde(default = "one")]
    pub proxies: usize,
}
fn one() -> usize {
    1
}
impl ClientAddress {
    pub fn valid(&self) -> bool {
        header::HeaderName::from_bytes(self.header.as_bytes()).is_ok()
            && (1..=5).contains(&self.proxies)
    }
    /// Each server adds the address it heard from at the end. Everything before the ones we trust came with the request.
    pub(crate) fn find(&self, headers: &HeaderMap) -> Option<IpAddr> {
        let all: Vec<&str> = headers
            .get_all(self.header.as_str())
            .iter()
            .map(|v| v.to_str().unwrap_or_default())
            .flat_map(|v| v.split(','))
            .collect();
        let at = all.len().checked_sub(self.proxies)?;
        let value = all.get(at)?.trim();
        let address = value.parse::<IpAddr>().ok();
        let address =
            address.or_else(|| value.parse::<std::net::SocketAddr>().ok().map(|s| s.ip()))?;
        Some(address.to_canonical())
    }
}
/// What to tell an administrator when sessions stay open for longer than the ISM asks for.
pub(crate) fn too_long(lock: Option<i64>) -> Option<String> {
    let now = match lock {
        Some(seconds) if seconds <= LONGEST => return None,
        Some(seconds) => format!("Sessions lock after {} minutes without use", seconds / 60),
        None => "Sessions don\u{2019}t lock when nobody uses them. They end after an hour".into(),
    };
    Some(format!("{now}. The ISM asks for 15 minutes at most. Whoever runs the server can change it. The Administrator Guide, guide 1, says how."))
}
/// A page that refreshes itself says so. Anything else is somebody doing something.
pub(crate) fn in_use(headers: &HeaderMap) -> bool {
    !headers.contains_key("hx-request")
}
/// A page asks for this while somebody is reading it, and before it hides what it shows.
pub async fn active(
    State(state): State<AppState>,
    Path(org): Path<Uuid>,
    headers: HeaderMap,
) -> Result<StatusCode> {
    web::session(&state, &headers, org).await?;
    Ok(StatusCode::NO_CONTENT)
}
pub async fn watch(State(state): State<AppState>, request: Request, next: Next) -> Response {
    let address = state
        .portal
        .address
        .as_ref()
        .and_then(|a| a.find(request.headers()));
    let method = request.method().clone();
    let page = request
        .extensions()
        .get::<MatchedPath>()
        .and_then(|route| kind_of_page(route.as_str(), request.uri().path()));
    let headers = request.headers().clone();
    brigalow_store::coming_from(address, async {
        let response = next.run(request).await;
        let refused = response.status() == StatusCode::FORBIDDEN;
        if let Some(page) = page.filter(|_| refused) {
            if let Err(error) = denied(&state, &headers, method.as_str(), page).await {
                tracing::warn!(%error, "a refused action couldn't be written in the audit log");
            }
        }
        response
    })
    .await
}
/// Which organisation, and what kind of page. It goes by the address as it's written in the program, so that trying each
/// person or file counts once, and nobody can write words of their own in the log.
fn kind_of_page(route: &str, path: &str) -> Option<(Uuid, String)> {
    let kind = ["/orgs/{org}", "/v1/orgs/{org}"]
        .into_iter()
        .find_map(|start| route.strip_prefix(start))?;
    let org = path.split('/').find_map(|p| p.parse().ok())?;
    let kind = kind.trim_start_matches('/');
    let kind = if kind.is_empty() { "overview" } else { kind };
    Some((org, kind.to_string()))
}
async fn denied(
    state: &AppState,
    headers: &HeaderMap,
    method: &str,
    (org, page): (Uuid, String),
) -> std::result::Result<(), brigalow_store::Error> {
    let Some(actor) = web::whoever(state, headers, org).await? else {
        return Ok(());
    };
    let tenant = state.store.whole(org, Why::WhoIsAsking);
    let person = auth::hash(&actor);
    let key = auth::hash(&serde_json::json!([actor, method, page]).to_string());
    if tenant.take_denial_slot(&key, &person, &actor).await? {
        let details = serde_json::json!({ "method": method });
        tenant
            .record(&actor, "access.denied", &page, details)
            .await?;
    }
    Ok(())
}
/// A sign-in that came back and couldn't be finished. Nobody knows who it was.
pub(crate) async fn sign_in_failed(state: &AppState, org: Uuid, provider: &str) {
    // Anybody can ask for an address that doesn't exist, with words of their own in it.
    let all = state.identity.iter().flat_map(|i| &i.config.authorities);
    let mut ours = all.filter(|a| a.org_id == org && a.human.is_some());
    if !ours.any(|a| a.name == provider) {
        return;
    }
    let tenant = state.store.whole(org, Why::SigningIn);
    let from = brigalow_store::address().map_or_else(|| "unknown".into(), |a| a.to_string());
    let written = async {
        if tenant.take_sign_in_slot(&auth::hash(&from)).await? {
            let details = serde_json::json!({});
            tenant
                .record("system", "access.sign_in_failed", provider, details)
                .await?;
        }
        Ok::<_, brigalow_store::Error>(())
    };
    if let Err(error) = written.await {
        tracing::warn!(%error, "a failed sign-in couldn't be written in the audit log");
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_an_address_that_our_own_server_wrote_is_believed() {
        let find = |proxies, values: &[&str]| {
            let mut headers = HeaderMap::new();
            for v in values {
                headers.append("x-forwarded-for", v.parse().unwrap());
            }
            let header = "x-forwarded-for".into();
            let found = ClientAddress { header, proxies }.find(&headers);
            found.map(|a| a.to_string()).unwrap_or_default()
        };
        assert_eq!(find(1, &["203.0.113.7"]), "203.0.113.7");
        // Whoever sent it wrote the first one.
        assert_eq!(find(1, &["10.0.0.1, 203.0.113.7"]), "203.0.113.7");
        assert_eq!(find(1, &["10.0.0.1", "203.0.113.7"]), "203.0.113.7");
        assert_eq!(find(2, &["1.1.1.1, 203.0.113.7, 10.0.0.9"]), "203.0.113.7");
        assert_eq!(find(1, &["203.0.113.7:51234"]), "203.0.113.7");
        assert_eq!(find(1, &["2001:db8::1"]), "2001:db8::1");
        assert_eq!(find(1, &["::ffff:203.0.113.7"]), "203.0.113.7");
        for nothing in [&[][..], &["unknown"], &["203.0.113.7, <script>"], &[""]] {
            assert_eq!(find(1, nothing), "");
        }
        assert_eq!(find(3, &["203.0.113.7"]), "");
    }
    #[test]
    fn refused_pages_go_by_their_kind_and_never_by_what_was_asked_for() {
        let org = Uuid::from_u128(7);
        let page = |route: &str, path: &str| kind_of_page(route, path).map(|p| p.1);
        let users = format!("/orgs/{org}/users/kim");
        let kind = page("/orgs/{org}/users/{key}", &users);
        assert_eq!(kind.as_deref(), Some("users/{key}"));
        let home = page("/orgs/{org}", &format!("/orgs/{org}"));
        assert_eq!(home.as_deref(), Some("overview"));
        let tokens = page("/v1/orgs/{org}/tokens", &format!("/v1/orgs/{org}/tokens"));
        assert_eq!(tokens.as_deref(), Some("tokens"));
        assert!(page("/static/app.css", "/static/app.css").is_none());
    }
    #[test]
    fn administrators_are_told_when_sessions_stay_open_too_long() {
        assert_eq!((too_long(Some(60)), too_long(Some(LONGEST))), (None, None));
        assert!(too_long(Some(1800))
            .unwrap()
            .starts_with("Sessions lock after 30 minutes"));
        assert!(too_long(None).unwrap().starts_with("Sessions don"));
    }
    #[test]
    fn a_lock_is_from_one_minute_to_an_hour() {
        let lock = |lock_after_minutes| Config { lock_after_minutes }.lock();
        assert_eq!((lock(None), lock(Some(15))), (Ok(None), Ok(Some(LONGEST))));
        assert!([0, -1, 61].into_iter().all(|m| lock(Some(m)).is_err()));
    }
}
