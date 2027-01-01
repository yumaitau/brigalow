//! Locks a session that nobody is using, signs people out of their sign-in service as well, and writes down where
//! requests come from and which ones were refused.
use crate::{
    auth,
    web::{self, Result},
    AppState,
};
use axum::{
    extract::{Path, Request, State},
    http::{header, HeaderMap, StatusCode},
    middleware::Next,
    response::Response,
};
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
    let (method, path) = (request.method().clone(), request.uri().path().to_owned());
    let headers = request.headers().clone();
    brigalow_store::coming_from(address, async {
        let response = next.run(request).await;
        if response.status() == StatusCode::FORBIDDEN {
            if let Err(error) = denied(&state, &headers, method.as_str(), &path).await {
                tracing::warn!(%error, "a refused action couldn't be written in the audit log");
            }
        }
        response
    })
    .await
}
/// The same page for everybody's files and people, so that trying each one only counts once.
fn kind_of_page(path: &str) -> Option<(Uuid, String)> {
    let parts: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    let (org, rest) = match parts.as_slice() {
        ["orgs", org, rest @ ..] | ["v1", "orgs", org, rest @ ..] => (org.parse().ok()?, rest),
        _ => return None,
    };
    let plain =
        |p: &&str| match p.len() <= 30 && p.bytes().all(|b| b.is_ascii_lowercase() || b == b'-') {
            true => p.to_string(),
            false => "...".into(),
        };
    let rest: Vec<String> = rest.iter().take(8).map(plain).collect();
    Some((org, rest.join("/")))
}
async fn denied(
    state: &AppState,
    headers: &HeaderMap,
    method: &str,
    path: &str,
) -> std::result::Result<(), brigalow_store::Error> {
    let Some((org, page)) = kind_of_page(path) else {
        return Ok(());
    };
    let Some(actor) = web::whoever(state, headers, org).await? else {
        return Ok(());
    };
    let tenant = state.store.tenant(org);
    let key = auth::hash(&serde_json::json!([actor, method, page]).to_string());
    if tenant.take_denial_slot(&key, &actor).await? {
        let details = serde_json::json!({ "method": method });
        let page = if page.is_empty() {
            "overview".into()
        } else {
            page
        };
        tenant
            .record(&actor, "access.denied", &page, details)
            .await?;
    }
    Ok(())
}
/// A sign-in that came back and couldn't be finished. Nobody knows who it was.
pub(crate) async fn sign_in_failed(state: &AppState, org: Uuid, provider: &str) {
    let tenant = state.store.tenant(org);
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
        let page = |rest: &str| kind_of_page(&format!("/orgs/{org}{rest}")).unwrap().1;
        assert_eq!(page("/users"), "users");
        assert_eq!(
            page(&format!("/scripts/{org}/decisions")),
            "scripts/.../decisions"
        );
        assert_eq!(page("/users/WyJodHRwcz"), "users/...");
        assert_eq!(page("/<script>"), "...");
        assert_eq!(
            kind_of_page(&format!("/v1/orgs/{org}/tokens")).unwrap().1,
            "tokens"
        );
        assert!(
            kind_of_page("/static/app.css").is_none() && kind_of_page("/orgs/x/users").is_none()
        );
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
