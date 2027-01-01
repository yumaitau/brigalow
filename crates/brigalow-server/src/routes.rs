//! Every address that the server answers, and what it may show. The router is built from this list and from nothing else, so
//! nobody can add one without saying which rule it follows. `tests/support/walk.rs` then tries each of them.
use crate::{
    again, approvals, folders, help, intake, keys, log, mail, manage, owners, register, retention,
    second, sessions, siem, signing, threats, users, web, AppState,
};
use axum::{
    extract::{DefaultBodyLimit, Path, State},
    handler::Handler,
    http::{HeaderMap, Method, StatusCode},
    routing::{on, MethodFilter, MethodRouter},
    Json, Router,
};
use uuid::Uuid;

/// What an address may show to somebody whose roles are all in projects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rule {
    /// It says nothing about files, and hasn't the menu with its numbers either: signing in, pictures, health.
    Nothing,
    /// It's about one thing, by its ID in the address or the form. If it's in another team, the answer is the same as for
    /// an ID that doesn't exist.
    One(Thing),
    /// A list, a count, or a page with the menu. What other teams have changes nothing on it.
    Many,
    /// Refused, and why.
    Closed(&'static str),
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Thing {
    File,
    Folder,
    Request,
    Key,
    Policy,
    Window,
    Project,
}
use Rule::{Closed, Many, Nothing, One};
use Thing::{File, Key, Policy, Project, Request, Window};

pub(crate) const ADMINISTRATOR: &str =
    "Only an administrator can do this, for the whole organisation";
const CUSTODIAN: &str = "Only a key custodian can do this, for the whole organisation";
const NEW_PROJECT: &str = "Somebody who only has roles in projects can't make a new one";
const LOG: &str = "An entry in the audit log doesn't say which project it's about";
const BLOCK_LIST: &str = "With only some of the blocked files, the list would look complete";
const KEPT: &str = "It counts the files of the whole organisation";
const LISTS: &str =
    "Threat lists are for the whole organisation. A file's own page says if it's on one";
const SENDS: &str = "It's about what Brigalow sends for the whole organisation";

/// The most that a request may send, unless its route says otherwise.
const ORDINARY: usize = 65_536;

pub struct Route {
    pub method: Method,
    pub path: &'static str,
    pub rule: Rule,
    /// The most that a request may send, in bytes. `None` is what axum allows by itself, 2 MB.
    most: Option<usize>,
    handler: MethodRouter<AppState>,
}
impl Route {
    fn new<H, T>(
        (method, filter): (Method, MethodFilter),
        path: &'static str,
        rule: Rule,
        handler: H,
    ) -> Self
    where
        H: Handler<T, AppState>,
        T: 'static,
    {
        Self {
            method,
            path,
            rule,
            most: None,
            handler: on(filter, handler),
        }
    }
    pub(crate) fn get<H, T>(path: &'static str, rule: Rule, handler: H) -> Self
    where
        H: Handler<T, AppState>,
        T: 'static,
    {
        Self::new((Method::GET, MethodFilter::GET), path, rule, handler)
    }
    pub(crate) fn post<H, T>(path: &'static str, rule: Rule, handler: H) -> Self
    where
        H: Handler<T, AppState>,
        T: 'static,
    {
        Self::new((Method::POST, MethodFilter::POST), path, rule, handler)
    }
    pub(crate) fn delete<H, T>(path: &'static str, rule: Rule, handler: H) -> Self
    where
        H: Handler<T, AppState>,
        T: 'static,
    {
        Self::new((Method::DELETE, MethodFilter::DELETE), path, rule, handler)
    }
    pub(crate) fn takes(mut self, most: usize) -> Self {
        self.most = Some(most);
        self
    }
}
/// Every route. Uploads and folders keep theirs beside their handlers.
pub fn all() -> Vec<Route> {
    let mut all: Vec<_> = ours().into_iter().map(|r| r.takes(ORDINARY)).collect();
    all.extend(intake::routes());
    all.extend(folders::routes());
    all
}
/// The only place that adds a route to the router. A test looks for any other.
pub(crate) fn router() -> Router<AppState> {
    all().into_iter().fold(Router::new(), |router, route| {
        let handler = match route.most {
            Some(most) => route.handler.layer(DefaultBodyLimit::max(most)),
            None => route.handler,
        };
        router.route(route.path, handler)
    })
}
/// One thing from the API, by its ID.
fn object(path: &'static str, rule: Rule, kind: web::RouteKind) -> Route {
    Route::get(
        path,
        rule,
        move |State(state): State<AppState>,
              Path((org, id)): Path<(Uuid, Uuid)>,
              headers: HeaderMap| async move {
            web::object(state, headers, org, id, kind).await
        },
    )
}
fn change_key(path: &'static str, operation: keys::Operation) -> Route {
    Route::post(
        path,
        Closed(CUSTODIAN),
        move |State(state): State<AppState>,
              Path((org, id)): Path<(Uuid, Uuid)>,
              headers: HeaderMap,
              Json(input): Json<keys::Input>| async move {
            keys::mutate(state, org, id, headers, input, operation).await
        },
    )
}
#[rustfmt::skip]
fn ours() -> Vec<Route> {
    vec![
        Route::get("/healthz", Nothing, crate::health),
        Route::get("/livez", Nothing, || async { StatusCode::OK }),

        object("/v1/orgs/{org}/projects/{id}", One(Project), web::RouteKind::Project),
        object("/v1/orgs/{org}/keys/{id}", One(Key), web::RouteKind::Key),
        object("/v1/orgs/{org}/policies/{id}", One(Policy), web::RouteKind::Policy),
        object("/v1/orgs/{org}/requests/{id}", One(Request), web::RouteKind::Request),
        Route::post(keys::CREATE, Closed(CUSTODIAN), keys::generate),
        change_key("/v1/orgs/{org}/keys/{id}/csr", keys::Operation::Csr),
        change_key("/v1/orgs/{org}/keys/{id}/certificate", keys::Operation::Import),
        change_key("/v1/orgs/{org}/keys/{id}/activate", keys::Operation::Activate),
        change_key("/v1/orgs/{org}/keys/{id}/disable", keys::Operation::Disable),
        change_key("/v1/orgs/{org}/keys/{id}/retire", keys::Operation::Retire),
        Route::post(signing::CREATE_POLICY, One(Project), signing::create_policy),
        Route::get(signing::LOOKUP_POLICY, One(Policy), signing::lookup_policy),
        Route::post(signing::SUBMIT, One(Project), signing::submit),
        Route::post("/v1/orgs/{org}/requests/{id}/decisions", One(Request), approvals::decide),
        Route::post("/v1/orgs/{org}/keys/{id}/windows", Closed(CUSTODIAN), approvals::create_window),
        Route::get("/v1/orgs/{org}/windows/{id}", One(Window), approvals::window),
        Route::post("/v1/orgs/{org}/windows/{id}/close", Closed(CUSTODIAN), approvals::close_window),

        Route::get("/", Nothing, web::root),
        Route::get("/orgs/{org}/sign-in", Nothing, web::sign_in),
        Route::get("/orgs/{org}/signed-out", Nothing, web::signed_out),
        Route::get("/static/htmx.js", Nothing, approvals::htmx),
        Route::get("/static/complete.js", Nothing, approvals::complete_js),
        Route::get("/static/copy.js", Nothing, help::copy_js),
        Route::get("/static/certificate.js", Nothing, help::certificate_js),
        Route::get("/static/drafts.js", Nothing, approvals::drafts_js),
        Route::get("/static/times.js", Nothing, approvals::times_js),
        Route::get("/static/frame.js", Nothing, approvals::frame_js),
        Route::get("/static/favicon.svg", Nothing, approvals::favicon),
        Route::get("/static/ui-sdk.css", Nothing, approvals::ui_css),
        Route::get("/static/app.css", Nothing, approvals::app_css),
        Route::get("/static/fonts/{name}", Nothing, approvals::font),
        Route::get("/static/organisation-logo", Nothing, web::logo),

        Route::get("/orgs/{org}/audit", Closed(LOG), log::page),
        Route::get("/orgs/{org}/audit/export", Closed(LOG), log::export),
        Route::get("/orgs/{org}/signed", Many, register::page),
        Route::get("/orgs/{org}/signed/reviewers", Many, register::pairs),
        Route::get("/orgs/{org}/signed/numbers", Many, register::numbers),
        Route::get("/orgs/{org}/signed/export", Many, register::export),
        Route::get("/orgs/{org}/signed/block-list", Closed(BLOCK_LIST), again::block_list),
        Route::post("/orgs/{org}/signed/hand-over", Closed(ADMINISTRATOR), owners::hand_over),
        Route::get("/orgs/{org}/help", Many, help::index_page),
        Route::get("/orgs/{org}/about", Many, help::about),
        Route::get("/orgs/{org}/about/notices", Nothing, help::notices),
        Route::get("/orgs/{org}/help/{topic}", Many, help::topic_page),
        Route::get("/orgs/{org}/tools/Send-ForSigning.ps1", Nothing, help::sender),
        Route::get("/orgs/{org}/siem", Closed(SENDS), siem::page),
        Route::post("/orgs/{org}/siem/test", Closed(SENDS), siem::test),
        Route::get("/orgs/{org}/threats", Closed(LISTS), threats::page),
        Route::post("/orgs/{org}/threats", Closed(LISTS), threats::allow),
        Route::get("/orgs/{org}/email", Closed(SENDS), mail::page),
        Route::get("/orgs/{org}/retention", Closed(KEPT), retention::page),
        Route::post("/orgs/{org}/retention", Closed(KEPT), retention::change),
        Route::post("/orgs/{org}/retention/review", Closed(KEPT), retention::review),
        Route::post("/orgs/{org}/email/test", Closed(SENDS), mail::test),
        Route::get("/orgs/{org}/users", Closed(ADMINISTRATOR), users::list),
        Route::get("/orgs/{org}/users/export", Closed(ADMINISTRATOR), users::export),
        Route::get("/orgs/{org}/users/{key}", Closed(ADMINISTRATOR), users::page),
        Route::post("/orgs/{org}/users/{key}", Closed(ADMINISTRATOR), users::change),
        Route::get("/orgs/{org}/keys", Many, manage::keys_list),
        Route::post("/orgs/{org}/keys", Closed(CUSTODIAN), manage::create_key_form),
        Route::get("/orgs/{org}/keys/{id}", One(Key), manage::key_page),
        Route::post("/orgs/{org}/keys/{id}", Closed(CUSTODIAN), manage::mutate_key_form),
        Route::get("/orgs/{org}/policies", Many, manage::policies_list),
        Route::post("/orgs/{org}/policies", One(Project), manage::create_policy_form),
        Route::post("/orgs/{org}/policies/{id}/confirm", One(Policy), second::confirm_policy),
        Route::post("/orgs/{org}/policies/{id}/remove", One(Policy), second::remove_proposal),
        Route::post("/orgs/{org}/windows", Closed(CUSTODIAN), manage::create_window_form),
        Route::post("/orgs/{org}/windows/{id}/close", Closed(CUSTODIAN), manage::close_window_form),
        Route::get("/orgs/{org}/requests", Many, approvals::queue),
        Route::get("/orgs/{org}/requests/{id}", One(Request), approvals::page),
        Route::post("/orgs/{org}/requests/{id}/decisions", One(Request), approvals::form),
        Route::post("/orgs/{org}/requests/{id}/withdraw", One(Request), approvals::withdraw),
        // The same, from a script's own page, so that anyone who has to sign in first comes back to it.
        Route::post("/orgs/{org}/scripts/{id}/decisions", One(File), approvals::form),
        Route::post("/orgs/{org}/scripts/{id}/mistake", One(File), approvals::mistake),
        Route::post("/orgs/{org}/scripts/{id}/needed", One(File), owners::needed),
        Route::post("/orgs/{org}/scripts/{id}/withdraw", One(File), approvals::withdraw),
        Route::post("/v1/orgs/{org}/projects", Closed(NEW_PROJECT), web::create_project),
        Route::post("/v1/orgs/{org}/tokens", Closed(ADMINISTRATOR), web::issue_token),
        Route::delete("/v1/orgs/{org}/tokens/{id}", Closed(ADMINISTRATOR), web::revoke_token),
        Route::get("/auth/{org}/{provider}/login", Nothing, web::login),
        Route::get("/auth/{org}/{provider}/callback", Nothing, web::callback),
        Route::post("/auth/{org}/{provider}/complete", Nothing, web::complete),
        Route::post("/auth/{org}/{provider}/cli", Nothing, web::cli),
        Route::get("/orgs/{org}", Many, web::home),
        Route::post("/orgs/{org}/projects", Closed(NEW_PROJECT), web::project_form),
        Route::get("/orgs/{org}/projects/{id}", One(Project), web::project_page),
        Route::post("/orgs/{org}/logout", Nothing, web::logout),
        Route::get("/orgs/{org}/active", Nothing, sessions::active),
    ]
}
#[cfg(test)]
mod tests {
    use std::path::Path;

    /// AT-TEN-02: nothing else gives the router an address, so no address is without a rule.
    #[test]
    fn a_route_can_only_come_from_the_list() {
        fn files(folder: &Path, found: &mut Vec<std::path::PathBuf>) {
            for entry in std::fs::read_dir(folder).unwrap() {
                let path = entry.unwrap().path();
                match path.is_dir() {
                    true => files(&path, found),
                    false => found.push(path),
                }
            }
        }
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut all = vec![];
        files(&root, &mut all);
        // Spelled in two parts, so that this test doesn't find itself.
        let words = [
            concat!(".rou", "te("),
            concat!(".route_ser", "vice("),
            concat!(".ne", "st("),
            concat!(".nest_ser", "vice("),
            concat!(".mer", "ge("),
            concat!(".fall", "back("),
            concat!(".fallback_ser", "vice("),
            concat!("Router::", "new("),
            concat!("Router::", "default("),
        ];
        let mut found = vec![];
        for path in all {
            let text = std::fs::read_to_string(&path).unwrap();
            let code: String = text.split_whitespace().collect();
            for word in words {
                for _ in 0..code.matches(word).count() {
                    found.push((path.strip_prefix(&root).unwrap().to_path_buf(), word));
                }
            }
        }
        found.sort();
        // The one in `lib.rs` is in a test of how the server stops. It has no address of Brigalow's.
        let only = ["lib.rs", "routes.rs"].map(|f| [words[0], words[7]].map(|w| (f.into(), w)));
        assert_eq!(found, only.concat());
    }
}
