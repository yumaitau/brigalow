//! A whole folder at once. The browser sends its files one at a time, and each one is checked, decided and
//! signed like any other upload. Nothing here can approve anything.
use crate::{
    intake::{self, Filter, Refused, Row, Said, Show, Status, Takes},
    needs::Needs,
    outcome::When,
    people::{clean, People},
    web::{self, Result, WebError},
    AppState,
};
use askama::Template;
use axum::{
    body::{Body, Bytes},
    extract::{Multipart, Path, Query, State},
    http::{header, HeaderMap, StatusCode},
    response::{Html, IntoResponse, Redirect, Response},
    Form, Json,
};
use brigalow_core::{
    intake::{
        kind, safe_path, valid_path, Kind, State as Checked, MAX_FOLDER_FILES, MAX_SCRIPT_BYTES,
    },
    rbac::{Action, Principal},
};
use brigalow_crypto::authenticode::ScriptError;
use brigalow_store::{
    folders::{Counts, Folder, FolderFile, Place, Placed},
    identity::Credential,
    intake::Listed,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    collections::HashSet,
    io::Write,
    sync::{Arc, Mutex},
    time::Duration,
};
use uuid::Uuid;

/// Files on one page of a folder.
const PAGE: usize = 200;
/// Signed copies in one .zip file, so a download can't outlast the network's patience.
const ZIP_FILES: usize = 250;
const ZIP_BYTES: usize = 100 * 1_048_576;
/// Files that can run things on Windows, or hold something that can, but that Brigalow doesn't sign. The report lists
/// them, so nobody thinks a clean result covers them.
const NOTED: [&str; 35] = [
    "bat", "cmd", "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta", "reg", "scr", "com", "doc",
    "dot", "xls", "xlt", "xla", "xlsb", "ppt", "pot", "pps", "ppa", "accdb", "mdb", "accde", "mde",
    "accda", "otm", "vsdm", "vssm", "vstm", "mpp", "mpt", "py", "pyw",
];
/// How long to wait for someone to read more of a download.
const STALLED: Duration = Duration::from_secs(60);
const ALREADY_SIGNED: &str =
    "It already has a signature. Check in Windows that it\u{2019}s one you trust.";

pub const API_NEW: &str = "/v1/orgs/{org}/projects/{id}/folders";
pub const API_FOLDER: &str = "/v1/orgs/{org}/folders/{id}";
pub const API_FILES: &str = "/v1/orgs/{org}/folders/{id}/files";

#[rustfmt::skip]
pub(crate) fn routes() -> Vec<crate::routes::Route> {
    use crate::routes::{Route, Rule::{Many, Nothing, One}, Thing::{Folder, Project}};
    vec![
        Route::post(API_NEW, One(Project), api_create),
        Route::get(API_FOLDER, One(Folder), api_folder),
        Route::post(API_FOLDER, One(Folder), api_progress),
        Route::post(API_FILES, One(Folder), api_add),
        Route::get("/orgs/{org}/folders", Many, index),
        Route::post("/orgs/{org}/folders", One(Project), create),
        Route::get("/orgs/{org}/folders/{id}", One(Folder), page),
        Route::post("/orgs/{org}/folders/{id}", One(Folder), progress),
        Route::get("/orgs/{org}/folders/{id}/sent", One(Folder), sent),
        Route::get("/orgs/{org}/folders/{id}/now", One(Folder), now),
        Route::post("/orgs/{org}/folders/{id}/check-again", One(Folder), check_again),
        Route::post("/orgs/{org}/folders/{id}/files", One(Folder), add).takes(MAX_SCRIPT_BYTES + 65536),
        Route::get("/orgs/{org}/folders/{id}/report", One(Folder), report),
        Route::get("/orgs/{org}/folders/{id}/signed", One(Folder), signed),
        Route::get("/static/folder.js", Nothing, script),
    ]
}
async fn script() -> impl IntoResponse {
    (
        [("content-type", "text/javascript; charset=utf-8")],
        include_str!("../static/folder.js"),
    )
}

/// What the form for choosing a folder needs. `id` is the folder to carry on with.
pub(crate) struct Chooser {
    pub id: Option<Uuid>,
    pub name: String,
    pub projects: Vec<(Uuid, String)>,
    /// Endings the browser sends, and ones it only mentions.
    pub endings: String,
    pub noted: String,
    pub max: usize,
    /// The same, for people.
    pub most: String,
    pub takes: Takes,
}
async fn chooser(
    state: &AppState,
    p: &Principal,
    folder: Option<&Folder>,
) -> Result<Option<Chooser>> {
    let may = |f: &Folder| f.owner == p.actor && p.allows_in(Action::Submit, f.project);
    if !p.allows_somewhere(Action::Submit) || folder.is_some_and(|f| !may(f)) {
        return Ok(None);
    }
    let mut projects = intake::projects(state, p).await?;
    projects.retain(|(id, _)| folder.is_none_or(|f| f.project == *id));
    if projects.is_empty() {
        return Ok(None);
    }
    Ok(Some(Chooser::new(
        folder.map(|f| (f.id, f.name.clone())),
        projects,
        intake::takes_for(state, p),
    )))
}
impl Chooser {
    /// `folder` is the one to carry on with, if there is one.
    pub(crate) fn new(
        folder: Option<(Uuid, String)>,
        projects: Vec<(Uuid, String)>,
        takes: Takes,
    ) -> Self {
        let list = |all: &[&str]| all.join(",");
        let mut endings = brigalow_core::intake::SCRIPT_ENDINGS.to_vec();
        let mut noted = NOTED.to_vec();
        noted.extend(brigalow_core::intake::PROGRAM_ENDINGS);
        match takes.macros {
            true => &mut endings,
            false => &mut noted,
        }
        .extend(brigalow_core::intake::MACRO_ENDINGS);
        let (id, name) = folder.map_or((None, String::new()), |(id, name)| (Some(id), name));
        Self {
            id,
            name,
            projects,
            endings: list(&endings),
            noted: list(&noted),
            max: MAX_FOLDER_FILES,
            most: crate::threats::thousands(MAX_FOLDER_FILES as i64),
            takes,
        }
    }
}
pub(crate) struct FolderRow {
    pub id: Uuid,
    pub name: String,
    pub who: String,
    pub when: When,
    pub counts: Counts,
}
#[derive(Template)]
#[template(path = "folders.html")]
pub(crate) struct IndexTemplate {
    pub shell: web::Shell,
    pub chooser: Option<Chooser>,
    /// A warning, if a key that uploads need can't sign.
    pub no_key: Option<intake::NoKey>,
    pub all: bool,
    pub folders: Vec<FolderRow>,
}
async fn viewer(state: &AppState, headers: &HeaderMap, org: Uuid) -> Result<Credential> {
    if !intake::enabled(state, org) {
        return Err(WebError(StatusCode::NOT_FOUND));
    }
    let session = web::session(state, headers, org).await?;
    if !session.principal.has_a_role() {
        return Err(WebError(StatusCode::FORBIDDEN));
    }
    Ok(session)
}
async fn index(
    State(state): State<AppState>,
    Path(org): Path<Uuid>,
    headers: HeaderMap,
) -> Result<Html<String>> {
    let session = viewer(&state, &headers, org).await?;
    let p = &session.principal;
    let all = p.sees_others();
    let tenant = state.store.acting_for(p);
    let listed = crate::again::listed(&state, org).await?;
    let mut folders = tenant.folders(intake::whose(p), None, &listed).await?;
    folders.retain(|f| p.permits_scope(f.project, None));
    let owners = folders.iter().map(|f| f.owner.as_str());
    let people = People::load(&tenant, &p.actor, owners).await?;
    let row = |f: &Folder| FolderRow {
        id: f.id,
        name: f.name.clone(),
        who: people.short(&f.owner),
        when: When(f.created_at),
        counts: f.counts,
    };
    let chooser = chooser(&state, p, None).await?;
    let no_key = match chooser.is_some() {
        true => intake::no_key(&state, p, None).await?,
        false => None,
    };
    html(IndexTemplate {
        chooser,
        no_key,
        shell: web::Shell::load(&state, org, &session, "scripts").await?,
        all,
        folders: folders.iter().map(row).collect(),
    })
}
fn html(page: impl Template) -> Result<Html<String>> {
    page.render()
        .map(Html)
        .map_err(|_| WebError(StatusCode::INTERNAL_SERVER_ERROR))
}
#[derive(Deserialize)]
struct CreateForm {
    csrf: String,
    project: Uuid,
    name: String,
    /// How many files there are to send.
    files: i32,
    #[serde(default)]
    reference: String,
}
fn fits(files: i32) -> Result<i32> {
    match (1..=MAX_FOLDER_FILES as i32).contains(&files) {
        true => Ok(files),
        false => Err(WebError(StatusCode::UNPROCESSABLE_ENTITY)),
    }
}
/// A name for the folder that's safe to use for a file too.
fn named(name: &str) -> String {
    let name = clean(name, 200).unwrap_or_default();
    let name = name.trim_end_matches(['.', ' ']);
    match !name.contains('/') && valid_path(name) {
        true => name.into(),
        false => "Folder".into(),
    }
}
async fn create(
    State(state): State<AppState>,
    Path(org): Path<Uuid>,
    headers: HeaderMap,
    Form(form): Form<CreateForm>,
) -> Result<Response> {
    web::check_origin(&state, &headers)?;
    let session = viewer(&state, &headers, org).await?;
    web::csrf(&session, Some(&form.csrf))?;
    let new = NewFolder {
        name: form.name,
        files: form.files,
        reference: form.reference,
    };
    start(&state, &session.principal, form.project, new).await
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewFolder {
    name: String,
    /// How many files there are to send.
    files: i32,
    #[serde(default)]
    reference: String,
}
async fn start(state: &AppState, p: &Principal, project: Uuid, new: NewFolder) -> Result<Response> {
    if !p.allows_somewhere(Action::Submit) {
        return Err(WebError(StatusCode::FORBIDDEN));
    }
    if !intake::takes_uploads(state, p.org_id, project) || !intake::reaches(p, project) {
        return Err(WebError(StatusCode::NOT_FOUND));
    }
    if !p.allows_in(Action::Submit, project) {
        return Err(WebError(StatusCode::FORBIDDEN));
    }
    let id = state
        .store
        .acting_for(p)
        .create_folder(
            &p.actor,
            project,
            &named(&new.name),
            clean(&new.reference, 100).as_deref(),
            fits(new.files)?,
        )
        .await?;
    Ok((StatusCode::CREATED, Json(serde_json::json!({ "id": id }))).into_response())
}
/// A folder this person may see. Everyone else is told it doesn't exist.
async fn visible(state: &AppState, p: &Principal, id: Uuid) -> Result<Folder> {
    let listed = crate::again::listed(state, p.org_id).await?;
    find(state, p, id, &listed).await
}
/// `listed` is the files a threat list names now. Without it, those count as signed.
async fn find(state: &AppState, p: &Principal, id: Uuid, listed: &[Uuid]) -> Result<Folder> {
    let folder = state.store.acting_for(p).folder(id, listed).await?;
    folder
        .filter(|f| {
            p.permits_scope(f.project, None) && (p.sees_all_in(f.project) || f.owner == p.actor)
        })
        .ok_or(WebError(StatusCode::NOT_FOUND))
}
/// The same, for someone who wants to add to it.
async fn own(state: &AppState, p: &Principal, id: Uuid) -> Result<Folder> {
    // This runs for every file someone sends, and none of that needs the totals.
    let folder = find(state, p, id, &[]).await?;
    match p.allows_in(Action::Submit, folder.project) && folder.owner == p.actor {
        true => Ok(folder),
        false => Err(WebError(StatusCode::FORBIDDEN)),
    }
}
#[derive(Deserialize)]
struct ProgressForm {
    csrf: String,
    /// How many files there are to send this time. Left out at the end.
    files: Option<i32>,
}
/// The browser says when it starts sending a folder again, and when it gets to the end.
async fn progress(
    State(state): State<AppState>,
    Path((org, id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
    Form(form): Form<ProgressForm>,
) -> Result<Json<serde_json::Value>> {
    web::check_origin(&state, &headers)?;
    let session = viewer(&state, &headers, org).await?;
    web::csrf(&session, Some(&form.csrf))?;
    moved(&state, &session.principal, id, form.files).await
}
async fn moved(
    state: &AppState,
    p: &Principal,
    id: Uuid,
    files: Option<i32>,
) -> Result<Json<serde_json::Value>> {
    own(state, p, id).await?;
    let tenant = state.store.acting_for(p);
    match files {
        Some(files) => tenant.resume_folder(&p.actor, id, fits(files)?).await?,
        None => tenant.finish_folder(&p.actor, id).await?,
    }
    Ok(Json(serde_json::json!({})))
}
/// What's already here, so carrying on sends only what's new, changed or didn't finish.
async fn sent(
    State(state): State<AppState>,
    Path((org, id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>> {
    let session = viewer(&state, &headers, org).await?;
    let p = &session.principal;
    let folder = visible(&state, p, id).await?;
    let files = state.store.acting_for(p).folder_files(folder.id).await?;
    let done = files.into_iter().filter_map(|f| match f.file {
        Ok(listed) if f.settled => Some((f.path, listed.intake.sha256.into())),
        _ => None,
    });
    Ok(Json(serde_json::Value::Object(done.collect())))
}
/// What a folder's page would say now, in a few words. Anything that's decided changes one of these.
fn now_says(c: &Counts) -> String {
    let signed = c.signed + c.blocked_since;
    let all = [c.files, c.busy, c.review, signed, c.stopped, c.left_out];
    all.map(|n| n.to_string()).join(" ")
}
/// A page that waits for a reviewer asks for this. See `intake::now_page`.
async fn now(
    State(state): State<AppState>,
    Path((org, id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
) -> Result<String> {
    let session = viewer(&state, &intake::by_itself(&headers), org).await?;
    // Which signed files a threat list names takes longer to work out, and this doesn't say.
    let folder = find(&state, &session.principal, id, &[]).await?;
    Ok(now_says(&folder.counts))
}
#[derive(Default)]
struct Part {
    csrf: Option<String>,
    path: Option<String>,
    skipped: Option<String>,
    content: Option<Vec<u8>>,
}
async fn add(
    State(state): State<AppState>,
    Path((org, id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
    mut form: Multipart,
) -> Result<Response> {
    let bad = |e: axum::extract::multipart::MultipartError| WebError(e.status());
    web::check_origin(&state, &headers)?;
    let session = viewer(&state, &headers, org).await?;
    let p = &session.principal;
    let folder = own(&state, p, id).await?;
    let _turn = intake::turn(&state).await?;
    let mut part = Part::default();
    while let Some(field) = form.next_field().await.map_err(bad)? {
        match field.name() {
            Some("csrf") => part.csrf = Some(field.text().await.map_err(bad)?),
            Some("path") => part.path = Some(field.text().await.map_err(bad)?),
            Some("skipped") => part.skipped = Some(field.text().await.map_err(bad)?),
            Some("file") => {
                // The token comes first, so nothing is buffered for a forged request.
                web::csrf(&session, part.csrf.as_deref())?;
                part.content = Some(Vec::from(field.bytes().await.map_err(bad)?));
            }
            _ => return Err(WebError(StatusCode::BAD_REQUEST)),
        }
    }
    web::csrf(&session, part.csrf.as_deref())?;
    let path = part.path.ok_or(WebError(StatusCode::BAD_REQUEST))?;
    put(&state, p, &folder, path, part.skipped, part.content).await
}
/// Puts one file in its place in a folder, or says why it can't go there.
async fn put(
    state: &AppState,
    p: &Principal,
    folder: &Folder,
    path: String,
    skipped: Option<String>,
    content: Option<Vec<u8>>,
) -> Result<Response> {
    let answer = |result: &str, message: &str| {
        let body = serde_json::json!({ "result": result, "message": message });
        Ok(Json(body).into_response())
    };
    let odd = !valid_path(&path);
    let path = if odd { safe_path(&path) } else { path };
    let place = Place {
        folder: folder.id,
        path: &path,
    };
    let tenant = state.store.acting_for(p);
    let sent = match odd {
        true => Err(Refused::Because("Its name, or a folder\u{2019}s name, has something in it that Windows doesn\u{2019}t allow. It\u{2019}s shown here with _ instead. Rename it, then choose the folder again.".into())),
        false => one(state, p, folder, place, skipped, content).await,
    };
    // It's listed with the reason, and sent again next time, like anything else that was left out.
    let sent = sent.map_err(|e| match e {
        Refused::Spent(gb) => Refused::Because(intake::spent(gb)),
        // It's listed as left out, with who has to do what. Sending the folder again later sends it again.
        Refused::TooEarly(why) => Refused::Because(why),
        e => e,
    });
    match sent {
        Ok(true) => answer("sent", ""),
        Ok(false) => answer("same", ""),
        Err(Refused::Because(why)) => {
            let signed = why == ScriptError::AlreadySigned.to_string();
            let why = if signed { ALREADY_SIGNED } else { &why };
            let placed = tenant.leave_out(&p.actor, place, why).await;
            match placed {
                Ok(Placed::Done) => answer("left_out", why),
                // Someone who put the signed copies back in their folder has nothing to fix.
                Ok(Placed::Kept) if signed => answer("same", ""),
                Ok(Placed::Kept | Placed::Twin) => answer("kept", why),
                // Every place in the folder is taken.
                Err(brigalow_store::Error::Invalid) => answer("full", ""),
                Err(e) => Err(e.into()),
            }
        }
        Err(Refused::Undecided) => answer("kept", "The version you sent before is still being checked or reviewed. Send this one once that\u{2019}s decided."),
        Err(Refused::Full | Refused::Spent(_)) => Err(WebError(StatusCode::TOO_MANY_REQUESTS)),
        Err(Refused::Broken | Refused::TooEarly(_)) => {
            Err(WebError(StatusCode::SERVICE_UNAVAILABLE))
        }
    }
}
// The same folders, for a script or a build system that signs in with a token. They follow the browser's rules, and
// reviewers see them on the same pages.

async fn api_create(
    State(state): State<AppState>,
    Path((org, project)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
    Json(new): Json<NewFolder>,
) -> Result<Response> {
    let p = intake::caller(&state, &headers, org, Some(project), true).await?;
    start(&state, &p, project, new).await
}
async fn api_caller(
    state: &AppState,
    headers: &HeaderMap,
    org: Uuid,
    id: Uuid,
    mutating: bool,
) -> Result<Principal> {
    // Only its project matters here, not how many files are blocked.
    let unknown = state.store.whole(org, brigalow_store::Why::WhoIsAsking);
    let folder = unknown.folder(id, &[]).await?;
    intake::caller(state, headers, org, folder.map(|f| f.project), mutating).await
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Progress {
    /// How many files there are to send this time. Left out at the end.
    #[serde(default)]
    files: Option<i32>,
}
async fn api_progress(
    State(state): State<AppState>,
    Path((org, id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
    Json(progress): Json<Progress>,
) -> Result<Json<serde_json::Value>> {
    let p = api_caller(&state, &headers, org, id, true).await?;
    moved(&state, &p, id, progress.files).await
}
#[derive(Deserialize)]
struct AddQuery {
    path: String,
    /// Why the contents aren't here: `big`, `unreadable` or `not_sent`.
    skipped: Option<String>,
}
async fn api_add(
    State(state): State<AppState>,
    Path((org, id)): Path<(Uuid, Uuid)>,
    Query(query): Query<AddQuery>,
    headers: HeaderMap,
    body: Body,
) -> Result<Response> {
    let p = api_caller(&state, &headers, org, id, true).await?;
    let folder = own(&state, &p, id).await?;
    let _turn = intake::turn(&state).await?;
    let content = match query.skipped {
        Some(_) => None,
        None => Some(intake::read(body, MAX_SCRIPT_BYTES).await?),
    };
    put(&state, &p, &folder, query.path, query.skipped, content).await
}
/// Everything about a folder in one answer, so waiting for a thousand files doesn't take a thousand questions.
async fn api_folder(
    State(state): State<AppState>,
    Path((org, id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>> {
    let p = api_caller(&state, &headers, org, id, false).await?;
    if !intake::enabled(&state, org) {
        return Err(WebError(StatusCode::NOT_FOUND));
    }
    if !p.has_a_role() {
        return Err(WebError(StatusCode::FORBIDDEN));
    }
    let folder = visible(&state, &p, id).await?;
    let files = files(&state, &p, id).await?;
    let key_off = key_off(&state.store.acting_for(&p), id).await?;
    let people = people_in(&state, &p, &folder, &files).await?;
    let now = crate::auth::now();
    let sending = being_sent(&folder, now);
    let needs = needs(&files, &key_off, sending);
    let each = files.into_iter().map(|file| {
        let settled = file.settled;
        let listed = file.file.as_ref().ok();
        let status = match listed {
            Some(l) if l.blocked_since => "blocked",
            // Copies of the sending script that are already out there know this one, and fail the run for it. The message
            // says that its author took it back.
            Some(l) if crate::outcome::state(l) == "withdrawn" => "rejected",
            Some(l) => crate::outcome::state_for_builds(l),
            // Nothing is wrong with the file, so whoever sent it shouldn't be told that it can't be signed. Copies of the
            // sending script that are already out there fail the run for this one, and send it again next time.
            None if file.file.as_ref().is_err_and(|e| intake::is_spent(e)) => "failed",
            None => LEFT_OUT,
        }
        .to_string();
        let sha256 = listed.map(|l| l.intake.sha256.clone());
        let waiting_for = listed.and_then(crate::outcome::waiting_for);
        let need = needs.unmet.get(&file.path).map(|n| n.sentence());
        let older = needs.older.contains(&file.path);
        let unsure = older || needs.hidden.contains(&file.path);
        let line = line(file, &p, now, &people, &key_off, &Default::default());
        serde_json::json!({
            "path": line.path,
            "needs": need,
            "needs_unknown": unsure,
            "checked_by_older": older,
            "id": line.id,
            "status": status,
            "message": line.note,
            "sha256": sha256,
            "settled": settled,
            "waiting_for": waiting_for,
        })
    });
    let each: Vec<_> = each.collect();
    // What's only waiting for a service isn't busy, or whoever sent it would go on asking until it's back.
    let away = each.iter().filter(|f| !f["waiting_for"].is_null()).count() as i64;
    let c = folder.counts;
    Ok(Json(serde_json::json!({
        "id": id,
        "name": folder.name,
        "reference": folder.reference,
        "expected": folder.expected,
        "all_sent": folder.sent_at.is_some(),
        "counts": {"files": c.files, "busy": c.busy - away, "review": c.review + away, "signed": c.signed, "blocked_since_signed": c.blocked_since, "stopped": c.stopped, "left_out": c.left_out},
        "files": each,
    })))
}

/// Sends one file for checking. False if an identical one is already in the folder.
async fn one(
    state: &AppState,
    p: &Principal,
    folder: &Folder,
    place: Place<'_>,
    skipped: Option<String>,
    content: Option<Vec<u8>>,
) -> std::result::Result<bool, Refused> {
    let name = place.path.rsplit('/').next().unwrap_or_default();
    if let Some(why) = intake::refusal(name, intake::takes_in(state, p.org_id, folder.project)) {
        return Err(Refused::Because(why));
    }
    if kind(name) == Kind::Program {
        return Err(Refused::Because("Upload programs and installers on the Scripts page, so you can say where each one came from.".into()));
    }
    let content = match (skipped.as_deref(), content) {
        (Some("big"), _) => {
            let most = brigalow_core::intake::most_bytes(name) / 1_048_576;
            return Err(Refused::Because(format!(
                "It\u{2019}s bigger than {most} MB, which is the most Brigalow can check."
            )));
        }
        (Some(_), _) | (None, None) => {
            return Err(Refused::Because("Your computer couldn\u{2019}t read it. Close it if it\u{2019}s open, then choose the folder again.".into()));
        }
        (None, Some(content)) => content,
    };
    let sha256 = format!("{:x}", Sha256::digest(&content));
    let tenant = state.store.acting_for(p);
    let same = tenant.same_file(&p.actor, place, name, &sha256).await;
    match same.map_err(|_| Refused::Broken)? {
        Some(Placed::Done) => return Ok(false),
        Some(Placed::Kept) => return Err(Refused::Undecided),
        Some(Placed::Twin) => return Err(Refused::Because(intake::TWIN.into())),
        None => {}
    }
    let said = Said::new(folder.reference.as_deref(), None);
    intake::accept(state, p, folder.project, name, said, content, Some(place)).await?;
    Ok(true)
}

/// Uploads in a folder that can't be downloaded or signed because of their signing key.
async fn key_off(
    tenant: &brigalow_store::Tenant,
    folder: Uuid,
) -> std::result::Result<HashSet<Uuid>, brigalow_store::Error> {
    let ended = crate::manage::ended_keys(tenant).await?;
    tenant.folder_key_off(folder, &ended).await
}
/// The next file in a folder that's waiting for this person.
pub(crate) async fn next(state: &AppState, p: &Principal, folder: Uuid) -> Result<Option<Uuid>> {
    let now = crate::auth::now();
    let tenant = state.store.acting_for(p);
    let files = tenant.folder_files(folder).await?;
    let key_off = key_off(&tenant, folder).await?;
    Ok(next_of(state, &files, p, now, &key_off))
}
/// The first one that nobody else has open, or just the first.
fn next_of(
    state: &AppState,
    files: &[FolderFile],
    p: &Principal,
    now: i64,
    key_off: &HashSet<Uuid>,
) -> Option<Uuid> {
    let waiting = files.iter().filter(|f| waits_for(f, p, now, key_off));
    let ids = waiting.filter_map(|f| Some(f.file.as_ref().ok()?.intake.id));
    let ids: Vec<Uuid> = ids.collect();
    let service = state.intake.as_ref();
    let free = |id: &&Uuid| service.is_none_or(|s| s.others_read(**id, &p.actor, now).is_none());
    ids.iter().find(free).or(ids.first()).copied()
}
fn waits_for(file: &FolderFile, p: &Principal, now: i64, key_off: &HashSet<Uuid>) -> bool {
    let Ok(listed) = &file.file else {
        return false;
    };
    if key_off.contains(&listed.intake.id) {
        return false;
    }
    listed.request.as_ref().is_some_and(|r| {
        let approval = r.approval.as_ref();
        r.state == "awaiting_approval"
            && approval.is_some_and(|a| a.may_decide(p, listed.intake.project, now))
    })
}
/// Some of the signed copies, as one download.
#[derive(Debug, PartialEq)]
pub(crate) struct Zip {
    pub label: String,
    /// The first and last file in it. Their places in the folder never change, but numbers would.
    pub from: String,
    pub to: String,
}
pub(crate) struct Line {
    pub path: String,
    /// `None` if it was never sent for checking.
    pub id: Option<Uuid>,
    pub status: Status,
    pub note: String,
    pub at: Option<When>,
}
#[derive(Template)]
#[template(path = "folder.html")]
pub(crate) struct FolderTemplate {
    pub shell: web::Shell,
    pub id: Uuid,
    pub name: String,
    pub who: String,
    pub mine: bool,
    pub when: When,
    pub reference: Option<String>,
    /// The build that every file here came from, if it was only one.
    pub build: Option<crate::builds::Shown>,
    pub counts: Counts,
    /// How many the browser set out to send.
    pub expected: i32,
    /// It hasn't got to the end. It may still be sending, or have stopped.
    pub sending: bool,
    pub stopped_early: bool,
    /// What `now_says` does, while only reviewers can change it.
    pub waiting: Option<String>,
    /// The first file waiting for this person's decision.
    pub next: Option<Uuid>,
    /// When Brigalow starts deleting the signed copies.
    pub keep_until: Option<When>,
    /// What just happened, after choosing the folder again.
    pub said: Option<String>,
    pub chooser: Option<Chooser>,
    /// A warning, if a key that uploads need can't sign.
    pub no_key: Option<intake::NoKey>,
    /// Signed files in this folder whose downloads have stopped because their signing key was turned off.
    pub signed_key_off: usize,
    /// Files waiting for a reviewer in this folder whose signing key can't sign.
    pub review_key_off: usize,
    pub zips: Vec<Zip>,
    /// Signed files that load ones that can't be rolled out: each one's page, its path and why.
    pub unmet: Vec<(Uuid, String, String)>,
    /// Signed files that start something nobody can name, while others in the folder can't be rolled out.
    pub hidden: Vec<(Uuid, String)>,
    /// Signed files that start something, where an older check may not have kept what.
    pub older: Option<crate::again::Older>,
    pub filters: Vec<Filter>,
    pub show: &'static str,
    pub lines: Vec<Line>,
    pub pages: Vec<(usize, bool)>,
}
impl FolderTemplate {
    /// Whether it still changes without anybody here doing anything.
    fn changes_by_itself(&self) -> bool {
        self.counts.busy > 0 || self.sending || self.waiting.is_some()
    }
    /// This page, with the files it shows.
    fn address(&self) -> String {
        let page = self.pages.iter().find(|(_, current)| *current);
        let page = page.map(|(n, _)| format!("&page={n}"));
        format!(
            "/orgs/{}/folders/{}?show={}{}",
            self.shell.org,
            self.id,
            self.show,
            page.unwrap_or_default()
        )
    }
    fn checking_again(&self) -> bool {
        self.older.as_ref().is_some_and(|o| o.waiting > 0)
    }
}
/// Signed files that load ones that can't be rolled out, by path. Nothing while files are still being checked or sent, because then
/// everything could still turn out fine.
fn needs(files: &[FolderFile], key_off: &HashSet<Uuid>, sending: bool) -> Needs {
    let checking = |f: &FolderFile| {
        let state = f.file.as_ref().map(crate::outcome::state);
        state.is_ok_and(|s| ["scanning", "signing"].contains(&s))
    };
    if sending || files.iter().any(checking) {
        return Default::default();
    }
    let read = |f: &FolderFile| match &f.file {
        Ok(l) => {
            let state = crate::outcome::state(l);
            let usable = state == "signed" && !l.blocked_since && !key_off.contains(&l.intake.id);
            let status = match state {
                _ if l.blocked_since => "is now blocked",
                "signed" => "was signed with a key that\u{2019}s turned off",
                "awaiting_approval" => "isn\u{2019}t signed (waiting for a reviewer)",
                "rejected" => "isn\u{2019}t signed (rejected)",
                "blocked" => "isn\u{2019}t signed (blocked)",
                "withdrawn" => "isn\u{2019}t signed (withdrawn)",
                "expired" => "isn\u{2019}t signed (not reviewed in time)",
                _ => "isn\u{2019}t signed (couldn\u{2019}t finish)",
            };
            (usable, status)
        }
        Err(why) => (why == ALREADY_SIGNED, "isn\u{2019}t signed (left out)"),
    };
    let all: Vec<_> = files
        .iter()
        .map(|f| {
            let (signed, status) = read(f);
            let said = f.file.as_ref().ok().map(|l| l.intake.starts());
            let (level, found) = said.unwrap_or_default();
            crate::needs::File {
                path: &f.path,
                signed,
                status,
                found,
                level,
            }
        })
        .collect();
    crate::needs::needs(&all)
}
/// What one file's page says about that.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Need {
    /// Why, and whether it's certain.
    Said(bool, String),
    /// An older check may not have kept what it starts.
    Older,
}
/// The same for one file, for its own page.
pub(crate) async fn need(state: &AppState, p: &Principal, listed: &Listed) -> Result<Option<Need>> {
    let id = listed.intake.id;
    let (_, found) = listed.intake.starts();
    if !crate::needs::loads_any(&listed.intake.name, found.into_iter()) {
        return Ok(None);
    }
    let tenant = state.store.acting_for(p);
    let from = tenant.sources(&[id]).await?.into_values().next();
    let Some(from) = from else {
        return Ok(None);
    };
    let Some(folder) = tenant.folder(from.folder, &[]).await? else {
        return Ok(None);
    };
    let files = files(state, p, from.folder).await?;
    let key_off = key_off(&tenant, from.folder).await?;
    let sending = being_sent(&folder, crate::auth::now());
    let needs = needs(&files, &key_off, sending);
    if needs.older.contains(&from.path) {
        return Ok(Some(Need::Older));
    }
    let certain = needs.unmet.contains_key(&from.path);
    let why = needs.sentence(&from.path);
    Ok(why.map(|why| Need::Said(certain, why)))
}
fn left_out(problem: &str) -> Status {
    Status {
        label: match problem == ALREADY_SIGNED {
            true => "Already signed",
            false => "Left out",
        },
        tone: match problem == ALREADY_SIGNED {
            true => "",
            false => "warn",
        },
        busy: false,
    }
}
fn line(
    file: FolderFile,
    p: &Principal,
    now: i64,
    people: &People,
    key_off: &HashSet<Uuid>,
    needs: &Needs,
) -> Line {
    match file.file {
        Ok(listed) => {
            let row = Row::new(&listed, p, now, people);
            // With this many files, most of them aren't being checked yet.
            let queued = listed.intake.state == Checked::Scanning;
            let state = crate::outcome::state(&listed);
            let off = !listed.blocked_since && key_off.contains(&listed.intake.id);
            let note = if queued {
                "Waiting its turn".into()
            } else if off && state == "signed" {
                "Downloads stopped: signing key turned off".into()
            } else if off && state == "awaiting_approval" {
                "Can\u{2019}t be signed: signing key off or expired".into()
            } else {
                match needs.sentence(&file.path) {
                    Some(need) => format!("{need}. {}", row.note),
                    None => row.note,
                }
            };
            Line {
                path: file.path,
                id: Some(row.id),
                status: row.status,
                note,
                at: row.at,
            }
        }
        Err(problem) => Line {
            path: file.path,
            id: None,
            status: left_out(&problem),
            note: problem,
            at: None,
        },
    }
}
/// Signed copies that can still be downloaded: where each one goes, its upload, its size and when it was signed.
struct Ready {
    path: String,
    id: Uuid,
    size: usize,
    at: Option<i64>,
}
fn ready(files: &[FolderFile], key_off: &HashSet<Uuid>) -> Vec<Ready> {
    let signed = |l: &&Listed| {
        crate::outcome::state(l) == "signed"
            && l.deleted_at.is_none()
            && !l.blocked_since
            && !key_off.contains(&l.intake.id)
    };
    let each = files.iter().filter_map(|f| {
        let listed = f.file.as_ref().ok().filter(signed)?;
        Some(Ready {
            path: f.path.clone(),
            id: listed.intake.id,
            size: listed.intake.size,
            at: listed.request.as_ref().and_then(|r| r.closed_at),
        })
    });
    each.collect()
}
/// How many files the folder's signed copies should have, if everything went well. That includes ones that never arrived,
/// but not ones that somebody else had signed already: they're fine as they are.
fn wanted(folder: &Folder, files: &[FolderFile]) -> usize {
    let theirs = files
        .iter()
        .filter(|f| matches!(&f.file, Err(why) if why == ALREADY_SIGNED))
        .count();
    let expected = usize::try_from(folder.expected).unwrap_or_default();
    files.len().max(expected).saturating_sub(theirs)
}
/// `files` is how many there should be.
fn zips(ready: &[Ready], files: usize) -> Vec<Zip> {
    let mut parts: Vec<(usize, usize)> = vec![];
    let (mut start, mut size) = (0, 0);
    for (i, file) in ready.iter().enumerate() {
        if i > start && (i - start >= ZIP_FILES || size + file.size > ZIP_BYTES) {
            parts.push((start, i));
            (start, size) = (i, 0);
        }
        size += file.size;
    }
    if start < ready.len() {
        parts.push((start, ready.len()));
    }
    let only = parts.len() == 1;
    let zip = |(start, end): (usize, usize)| Zip {
        label: match (only, end - start) {
            (true, n) if n < files => {
                format!("Download {n} of {files} signed (.zip)")
            }
            (true, 1) => "Download the signed copy (.zip)".into(),
            (true, n) => format!("Download {n} signed copies (.zip)"),
            _ => format!("Download signed copies {} to {end} (.zip)", start + 1),
        },
        from: ready[start].path.clone(),
        to: ready[end - 1].path.clone(),
    };
    parts.into_iter().map(zip).collect()
}
/// Which files go in a .zip, and what it's called. Both come from one look at the folder. `first` and `last` come from a
/// page's link, and more may have been signed since that page was opened. So if everything fits in one download, it has
/// everything. Otherwise its name says how many it has: a module only loads if all of it is signed, and whoever gets the
/// file may never have seen the folder's page. `files` is how many there should be.
fn to_send(
    folder: &str,
    ready: Vec<Ready>,
    (first, last): (usize, usize),
    files: usize,
) -> (String, Vec<Ready>) {
    let (first, last) = match zips(&ready, files).len() {
        1 => (0, ready.len() - 1),
        _ => (first, last),
    };
    let (n, signed) = (last - first + 1, ready.len());
    let name = match n {
        n if n < signed => {
            let (from, to) = (first + 1, last + 1);
            format!("{folder} - only {n} of {files} signed ({from} to {to}).zip")
        }
        n if n < files => format!("{folder} - only {n} of {files} signed.zip"),
        _ => format!("{folder} - signed.zip"),
    };
    (name, ready.into_iter().skip(first).take(n).collect())
}
#[derive(Default, Deserialize)]
struct PageQuery {
    #[serde(default)]
    show: Option<String>,
    #[serde(default)]
    page: usize,
    /// How many files were just sent, and how many hadn't changed.
    sent: Option<u32>,
    same: Option<u32>,
}
const LEFT_OUT: &str = "left_out";
/// A browser that has sent nothing for this many seconds has stopped. Waiting for a turn sends nothing either, so
/// it's long enough for the slowest checks.
const SENDING: i64 = 10 * 60;
/// Whether files are still on their way. A folder that somebody gave up on isn't, though nobody said that it's finished.
fn being_sent(folder: &Folder, now: i64) -> bool {
    folder.sent_at.is_none() && folder.added_at.unwrap_or(folder.created_at) + SENDING > now
}
/// Builds the page from what's stored, so tests can draw any folder.
#[allow(clippy::too_many_arguments)]
pub(crate) fn view(
    shell: web::Shell,
    p: &Principal,
    now: i64,
    (folder, files): (Folder, Vec<FolderFile>),
    people: &People,
    (show, page): (&str, usize),
    chooser: Option<Chooser>,
    key_off: &HashSet<Uuid>,
) -> FolderTemplate {
    let zips = zips(&ready(&files, key_off), wanted(&folder, &files));
    let next = files
        .iter()
        .find(|f| waits_for(f, p, now, key_off))
        .and_then(|f| f.file.as_ref().ok().map(|l| l.intake.id));
    let signed_key_off = files
        .iter()
        .filter(|f| {
            f.file.as_ref().is_ok_and(|l| {
                crate::outcome::state(l) == "signed"
                    && !l.blocked_since
                    && key_off.contains(&l.intake.id)
            })
        })
        .count();
    let review_key_off = files
        .iter()
        .filter(|f| {
            f.file.as_ref().is_ok_and(|l| {
                crate::outcome::state(l) == "awaiting_approval" && key_off.contains(&l.intake.id)
            })
        })
        .count();
    let recent = being_sent(&folder, now);
    let needs = needs(&files, key_off, recent);
    let named = |f: &FolderFile| Some((f.file.as_ref().ok()?.intake.id, f.path.clone()));
    let unmet = files
        .iter()
        .filter_map(|f| {
            let (id, path) = named(f)?;
            Some((id, path, needs.unmet.get(&f.path)?.sentence()))
        })
        .collect();
    let hidden = files.iter().filter(|f| needs.hidden.contains(&f.path));
    let hidden = hidden.filter_map(named).collect();
    let short = folder.sent_at.is_none();
    let lines: Vec<Line> = files
        .into_iter()
        .map(|f| line(f, p, now, people, key_off, &needs))
        .collect();
    let groups = Show::EVERY
        .into_iter()
        .map(|(group, name, label)| (Some(group), name, label));
    let groups: Vec<_> = groups.chain([(None, LEFT_OUT, "Left out")]).collect();
    let within = |group: Option<Show>, line: &Line| match group {
        Some(Show::All) => true,
        Some(group) => line.id.is_some() && group.includes(&line.status),
        None => line.id.is_none(),
    };
    let current = groups.iter().find(|(_, name, _)| *name == show);
    let (group, show, _) = *current.unwrap_or(&groups[0]);
    let filters = groups.iter().map(|(group, name, label)| Filter {
        name,
        label,
        count: lines.iter().filter(|l| within(*group, l)).count(),
        current: *name == show,
    });
    let filters = filters.collect();
    let mut lines: Vec<Line> = lines.into_iter().filter(|l| within(group, l)).collect();
    let last = lines.len().div_ceil(PAGE).max(1);
    let page = page.clamp(1, last);
    lines = lines
        .into_iter()
        .skip((page - 1) * PAGE)
        .take(PAGE)
        .collect();
    FolderTemplate {
        shell,
        id: folder.id,
        who: people.short(&folder.owner),
        mine: folder.owner == p.actor,
        name: folder.name,
        when: When(folder.created_at),
        reference: folder.reference,
        build: None,
        waiting: (folder.counts.review > 0 && folder.counts.busy == 0 && !(short && recent))
            .then(|| now_says(&folder.counts)),
        counts: folder.counts,
        expected: folder.expected,
        sending: short && recent,
        stopped_early: short && !recent,
        next,
        keep_until: None,
        said: None,
        chooser,
        no_key: None,
        signed_key_off,
        review_key_off,
        zips,
        unmet,
        hidden,
        older: None,
        filters,
        show,
        lines,
        pages: match last {
            1 => vec![],
            _ => (1..=last).map(|n| (n, n == page)).collect(),
        },
    }
}
/// A folder's files, with any that were blocked after they were signed marked as that.
async fn files(state: &AppState, p: &Principal, folder: Uuid) -> Result<Vec<FolderFile>> {
    let mut files = state.store.acting_for(p).folder_files(folder).await?;
    let sent = files.iter_mut().filter_map(|f| f.file.as_mut().ok());
    crate::again::mark(state, p.org_id, sent).await?;
    let sent = files.iter_mut().filter_map(|f| f.file.as_mut().ok());
    crate::intake::why_each_was_stopped(state, p, sent).await?;
    Ok(files)
}
/// Everyone whose name a folder may need.
async fn people_in(
    state: &AppState,
    p: &Principal,
    folder: &Folder,
    files: &[FolderFile],
) -> Result<People> {
    let listed = files.iter().filter_map(|f| f.file.as_ref().ok());
    let mut actors: Vec<&str> = listed.flat_map(intake::involved).collect();
    actors.push(&folder.owner);
    actors.sort_unstable();
    actors.dedup();
    let people = People::load(&state.store.acting_for(p), &p.actor, actors.into_iter()).await?;
    Ok(people.with(crate::people::Services::of(state, p.org_id)))
}
/// The signed files of a folder that an older check may not have said everything about: each one's page, its path, and whether
/// its copy is gone.
fn older(
    files: &[FolderFile],
    key_off: &HashSet<Uuid>,
    sending: bool,
) -> Vec<(Uuid, String, bool)> {
    let needs = needs(files, key_off, sending);
    let old = files.iter().filter(|f| needs.older.contains(&f.path));
    let one = |f: &FolderFile| {
        let listed = f.file.as_ref().ok()?;
        Some((
            listed.intake.id,
            f.path.clone(),
            listed.deleted_at.is_some(),
        ))
    };
    old.filter_map(one).collect()
}
/// Has those read again now. See `again::ask`.
async fn check_again(
    State(state): State<AppState>,
    Path((org, id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
    Form(form): Form<crate::again::CheckForm>,
) -> Result<Redirect> {
    web::check_origin(&state, &headers)?;
    let session = viewer(&state, &headers, org).await?;
    web::csrf(&session, Some(&form.csrf))?;
    let p = &session.principal;
    let folder = visible(&state, p, id).await?;
    let files = files(&state, p, id).await?;
    let key_off = key_off(&state.store.acting_for(p), id).await?;
    let old = older(&files, &key_off, being_sent(&folder, crate::auth::now()));
    let left = old.into_iter().filter(|(.., gone)| !gone);
    let left = left.map(|(id, ..)| id).collect();
    crate::again::ask(&state, p, folder.project, id, left).await?;
    Ok(Redirect::to(&format!("/orgs/{org}/folders/{id}")))
}
async fn page(
    State(state): State<AppState>,
    Path((org, id)): Path<(Uuid, Uuid)>,
    Query(query): Query<PageQuery>,
    headers: HeaderMap,
) -> Result<Html<String>> {
    let session = viewer(&state, &headers, org).await?;
    let p = &session.principal;
    let folder = visible(&state, p, id).await?;
    let files = files(&state, p, id).await?;
    let key_off = key_off(&state.store.acting_for(p), id).await?;
    let people = people_in(&state, p, &folder, &files).await?;
    let chooser = chooser(&state, p, Some(&folder)).await?;
    let shell = web::Shell::load(&state, org, &session, "scripts").await?;
    let project = folder.project;
    let ready: Vec<Uuid> = ready(&files, &key_off).iter().map(|r| r.id).collect();
    let old = older(&files, &key_off, being_sent(&folder, crate::auth::now()));
    let next = next_of(&state, &files, p, crate::auth::now(), &key_off);
    let mut page = view(
        shell,
        p,
        crate::auth::now(),
        (folder, files),
        &people,
        (query.show.as_deref().unwrap_or_default(), query.page),
        chooser,
        &key_off,
    );
    if page.chooser.is_some() {
        page.no_key = intake::no_key(&state, p, Some(project)).await?;
    }
    let tenant = state.store.acting_for(p);
    if let Some(retention) = tenant.retention().await? {
        let since = tenant.kept_since(&ready).await?;
        page.keep_until = since.and_then(|s| retention.until(true, s)).map(When);
    }
    page.build = crate::builds::of_folder(&tenant, id).await?;
    page.next = next;
    if !old.is_empty() {
        let link = format!("/orgs/{org}/folders/{id}/check-again");
        page.older = Some(crate::again::Older::new(&state, p, project, old, link).await?);
    }
    page.said = query.sent.zip(query.same).map(|(sent, same)| {
        let files = if sent == 1 { "file" } else { "files" };
        format!("{sent} {files} sent. {same} hadn\u{2019}t changed.")
    });
    html(page)
}
/// One value for a spreadsheet. A name that starts like a formula mustn't become one.
fn cell(value: &str) -> String {
    crate::log::cell(value)
}
/// The report, for a spreadsheet or an assessor.
fn csv(
    files: Vec<FolderFile>,
    p: &Principal,
    now: i64,
    people: &People,
    site: &str,
    key_off: &HashSet<Uuid>,
) -> String {
    // Excel needs the mark at the start to read names that aren't in English.
    let needs = needs(&files, key_off, false);
    let mut out = String::from("\u{feff}\"File\",\"Status\",\"Details\",\"Risk\",\"What the checks found\",\"Finished (UTC)\",\"SHA-256 of the original\",\"Link\"\r\n");
    for file in files {
        let about = file.file.as_ref().ok().map(|listed| {
            let verdict = listed.intake.verdict.as_ref();
            let found: Vec<String> = verdict
                .into_iter()
                .flat_map(|v| v.found())
                .map(|f| match f.line {
                    Some(n) => format!("Line {n}: {}", intake::visible_line(&f.detail)),
                    None => intake::visible_line(&f.detail),
                })
                .collect();
            (
                verdict.map_or("", |v| v.severity.as_str()),
                found.join("; "),
                listed.intake.sha256.clone(),
                format!("{site}/orgs/{}/scripts/{}", p.org_id, listed.intake.id),
            )
        });
        let (risk, found, sha256, link) = about.unwrap_or_default();
        let line = line(file, p, now, people, key_off, &needs);
        let at = line.at.map(|w| w.plain()).unwrap_or_default();
        let cells = [
            &line.path,
            line.status.label,
            &line.note,
            risk,
            &found,
            &at,
            &sha256,
            &link,
        ];
        out += &cells.map(cell).join(",");
        out += "\r\n";
    }
    out
}
async fn report(
    State(state): State<AppState>,
    Path((org, id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
) -> Result<Response> {
    let session = viewer(&state, &headers, org).await?;
    let p = &session.principal;
    let folder = visible(&state, p, id).await?;
    let files = files(&state, p, id).await?;
    let key_off = key_off(&state.store.acting_for(p), id).await?;
    let people = people_in(&state, p, &folder, &files).await?;
    let site = web::site(&state)?;
    let text = csv(files, p, crate::auth::now(), &people, site, &key_off);
    let text = crate::marking::rows(text, state.portal.marking, true);
    let name = format!("{} - report.csv", folder.name);
    crate::log::made(&state, org, &p.actor, &name, text.as_bytes()).await?;
    let mut response = intake::attachment((name, text.into_bytes()));
    let csv = header::HeaderValue::from_static("text/csv; charset=utf-8");
    response.headers_mut().insert(header::CONTENT_TYPE, csv);
    Ok(response)
}
/// What the .zip writer has written and nobody has sent yet.
#[derive(Clone, Default)]
struct Written(Arc<Mutex<Vec<u8>>>);
impl Written {
    fn take(&self) -> Vec<u8> {
        std::mem::take(&mut self.0.lock().unwrap_or_else(|e| e.into_inner()))
    }
}
impl Write for Written {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let mut all = self.0.lock().unwrap_or_else(|e| e.into_inner());
        all.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
type Writer = zip::ZipWriter<zip::write::StreamWriter<Written>>;
fn stamp(at: Option<i64>) -> zip::DateTime {
    let at = at.and_then(|at| time::OffsetDateTime::from_unix_timestamp(at).ok());
    at.and_then(|t| {
        let (date, time) = (t.date(), t.time());
        zip::DateTime::from_date_and_time(
            u16::try_from(date.year()).ok()?,
            date.month().into(),
            date.day(),
            time.hour(),
            time.minute(),
            time.second(),
        )
        .ok()
    })
    .unwrap_or_default()
}
async fn write(
    mut zip: Writer,
    path: String,
    at: Option<i64>,
    bytes: Vec<u8>,
) -> std::io::Result<Writer> {
    let work = tokio::task::spawn_blocking(move || {
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated)
            .last_modified_time(stamp(at));
        zip.start_file(path, options)?;
        zip.write_all(&bytes)?;
        Ok(zip)
    });
    work.await.map_err(std::io::Error::other)?
}
#[derive(Deserialize)]
struct Range {
    from: String,
    to: String,
}
async fn signed(
    State(state): State<AppState>,
    Path((org, id)): Path<(Uuid, Uuid)>,
    Query(range): Query<Range>,
    headers: HeaderMap,
) -> Result<Response> {
    let session = viewer(&state, &headers, org).await?;
    let p = session.principal.clone();
    let folder = visible(&state, &p, id).await?;
    let key_off = key_off(&state.store.acting_for(&p), id).await?;
    let all_files = files(&state, &p, id).await?;
    let ready = ready(&all_files, &key_off);
    let at = |path: &str| ready.iter().position(|r| r.path == path);
    let (Some(first), Some(last)) = (at(&range.from), at(&range.to)) else {
        return Err(WebError(StatusCode::NOT_FOUND));
    };
    if first > last {
        return Err(WebError(StatusCode::BAD_REQUEST));
    }
    let all = wanted(&folder, &all_files);
    let (name, files) = to_send(&folder.name, ready, (first, last), all);
    let turn = intake::zip_turn(&state).await?;
    let (send, receive) = tokio::sync::mpsc::channel::<std::io::Result<Bytes>>(2);
    let top = folder.name.clone();
    // One file is in memory at a time, however many there are.
    let address = brigalow_store::address();
    tokio::spawn(brigalow_store::coming_from(address, async move {
        let _turn = turn;
        let written = Written::default();
        let done = async {
            let mut zip = zip::ZipWriter::new_stream(written.clone());
            let mut missing = vec![];
            for file in files {
                // This carries on when the browser has gone, and only a few can run at once.
                let signed =
                    tokio::time::timeout(STALLED, intake::signed(&state, &p, file.id, None));
                match signed
                    .await
                    .unwrap_or(Err(WebError(StatusCode::SERVICE_UNAVAILABLE)))
                {
                    Ok((_, bytes)) => {
                        let path = format!("{top}/{}", file.path);
                        zip = write(zip, path, file.at, bytes).await?;
                    }
                    Err(_) => missing.push(file.path),
                }
                let bytes = written.take();
                // Nobody's listening any more, or they've stopped reading.
                let sent = send.send_timeout(Ok(bytes.into()), STALLED);
                if sent.await.is_err() {
                    return Err(std::io::ErrorKind::TimedOut.into());
                }
            }
            if !missing.is_empty() {
                let text = format!("These files are signed, but Brigalow couldn\u{2019}t include them. Open each one in Brigalow to see why.\r\n\r\n{}\r\n", missing.join("\r\n"));
                let path = format!("{top}/NOT INCLUDED.txt");
                zip = write(zip, path, None, text.into_bytes()).await?;
            }
            zip.finish()?;
            let _ = send.send_timeout(Ok(written.take().into()), STALLED).await;
            Ok::<_, std::io::Error>(())
        };
        if let Err(e) = done.await {
            // Ends the download early, so the browser says it failed instead of saving half a file.
            let _ = send.send_timeout(Err(e), STALLED).await;
        }
    }));
    let stream = futures_util::stream::unfold(receive, |mut receive| async move {
        receive.recv().await.map(|next| (next, receive))
    });
    let mut response = intake::attachment((name, vec![]));
    let zip = header::HeaderValue::from_static("application/zip");
    response.headers_mut().insert(header::CONTENT_TYPE, zip);
    response.headers_mut().remove(header::CONTENT_LENGTH);
    *response.body_mut() = Body::from_stream(stream);
    Ok(response)
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    fn file(path: &str, size: usize) -> Ready {
        Ready {
            path: path.into(),
            id: Uuid::nil(),
            size,
            at: None,
        }
    }
    /// The endings that a tool outside this program has under this name.
    fn endings(tool: &str, name: &str) -> BTreeSet<String> {
        let (_, rest) = tool.split_once(&format!("\n{name} = ")).expect(name);
        // A list goes on to the next line after a comma.
        let mut list = String::new();
        for line in rest.lines() {
            list += line;
            if !line.trim_end().ends_with(',') {
                break;
            }
        }
        let found = list.split(['\'', '"']).filter_map(|s| s.strip_prefix('.'));
        found.map(str::to_owned).collect()
    }
    /// The tools run without Brigalow, so each has lists of its own.
    #[test]
    fn the_tools_agree_about_what_can_be_signed() {
        use brigalow_core::intake::{MACRO_ENDINGS, PROGRAM_ENDINGS, SCRIPT_ENDINGS};
        let set = |all: &[&str]| all.iter().map(|e| e.to_string()).collect::<BTreeSet<_>>();
        let send = include_str!("../../../scripts/windows/Send-ForSigning.ps1");
        let report = include_str!("../../../scripts/windows/Get-SigningReport.ps1");
        let sandbox = include_str!("../../../deploy/sandbox/supervisor.py");
        for (tool, scripts, macros) in [
            (send, "$scriptTypes", "$officeTypes"),
            (report, "$scriptTypes", "$officeTypes"),
            (sandbox, "SCRIPTS", "MACROS"),
        ] {
            assert_eq!(endings(tool, scripts), set(&SCRIPT_ENDINGS));
            assert_eq!(endings(tool, macros), set(&MACRO_ENDINGS));
        }
        assert_eq!(endings(report, "$programTypes"), set(&PROGRAM_ENDINGS));
        // And about what can't.
        let noted = set(&NOTED);
        let programs = set(&PROGRAM_ENDINGS);
        assert_eq!(endings(send, "$listTypes"), &noted | &programs);
        let listed: BTreeSet<_> = [
            "$otherTypes",
            "$oldOfficeTypes",
            "$accessTypes",
            "$lockedAccessTypes",
            "$outlookTypes",
            "$visioTypes",
            "$projectTypes",
            "$pythonTypes",
        ]
        .into_iter()
        .flat_map(|name| endings(report, name))
        .collect();
        // The signing report never had these three.
        assert_eq!(&listed | &set(&["reg", "scr", "com"]), noted);
        assert_eq!(
            endings(report, "$windowsChecks"),
            set(&intake::WINDOWS_CHECKS)
        );
        // Everything that's only listed has a reason that says more than what Brigalow does sign.
        let takes = Takes {
            macros: true,
            programs: true,
            ..Default::default()
        };
        for end in NOTED {
            let why = intake::refusal(&format!("a.{end}"), takes).expect(end);
            let program = matches!(end, "scr" | "com");
            assert!(program || !why.starts_with("Only "), "{end}: {why}");
            // The most that the database keeps.
            assert!(why.chars().count() <= 500, "{end}: {why}");
        }
    }
    #[test]
    fn downloads_are_split_by_number_and_by_size() {
        assert_eq!(zips(&[], 0), []);
        let one = zips(&[file("a.ps1", 1)], 1);
        let part = zips(&[file("a.ps1", 1)], 5);
        assert_eq!(part[0].label, "Download 1 of 5 signed (.zip)");
        assert_eq!(one.len(), 1);
        assert_eq!(one[0].label, "Download the signed copy (.zip)");
        let many: Vec<_> = (0..600).map(|i| file(&format!("{i:03}.ps1"), 1)).collect();
        let parts = zips(&many, 600);
        let ends: Vec<_> = parts.iter().map(|z| (&*z.from, &*z.to)).collect();
        assert_eq!(
            ends,
            [
                ("000.ps1", "249.ps1"),
                ("250.ps1", "499.ps1"),
                ("500.ps1", "599.ps1")
            ]
        );
        assert_eq!(parts[1].label, "Download signed copies 251 to 500 (.zip)");
        // A file as big as the limit still goes somewhere.
        let big = [file("a", ZIP_BYTES), file("b", 1), file("c", ZIP_BYTES)];
        assert_eq!(zips(&big, 3).len(), 3);
    }
    #[test]
    fn the_name_of_a_download_is_about_what_is_in_it() {
        let many = |n: usize| (0..n).map(|i| file(&format!("{i:03}.ps1"), 1)).collect();
        let sent = |ready: usize, range, files| {
            let (name, files) = to_send("Tools", many(ready), range, files);
            (name, files.len())
        };
        assert_eq!(sent(5, (0, 4), 5), ("Tools - signed.zip".into(), 5));
        let some = ("Tools - only 3 of 5 signed.zip".into(), 3);
        assert_eq!(sent(3, (0, 2), 5), some);
        // An older page's link, from before the first or the last ones were signed, or only one of them.
        for old in [(0, 2), (2, 4), (1, 1)] {
            assert_eq!(sent(5, old, 5), ("Tools - signed.zip".into(), 5));
        }
        assert_eq!(sent(3, (1, 2), 5), some);
        // One of several never has the name of the whole folder, and no two have the same name.
        let part = "Tools - only 250 of 600 signed (251 to 500).zip";
        assert_eq!(sent(600, (250, 499), 600), (part.into(), 250));
        let last = "Tools - only 50 of 600 signed (501 to 550).zip";
        assert_eq!(sent(550, (500, 549), 600), (last.into(), 50));
    }
    #[test]
    fn a_spreadsheet_never_runs_a_file_name() {
        assert_eq!(cell("=cmd|' /C calc'!A0"), "\"'=cmd|' /C calc'!A0\"");
        assert_eq!(cell("@SUM(1)"), "\"'@SUM(1)\"");
        assert_eq!(cell("\n=1+1"), "\"'\n=1+1\"");
        assert_eq!(cell("\r+1"), "\"'\r+1\"");
        assert_eq!(cell("\t-1"), "\"'\t-1\"");
        assert_eq!(cell("  =HYPERLINK(\"x\")"), "\"'  =HYPERLINK(\"\"x\"\")\"");
        assert_eq!(cell("   @SUM(1)"), "\"'   @SUM(1)\"");
        assert_eq!(cell(" +cmd"), "\"' +cmd\"");
        assert_eq!(cell(" -cmd"), "\"' -cmd\"");
        assert_eq!(cell("  normal text"), "\"  normal text\"");
        assert_eq!(cell("Say \"hi\", twice"), "\"Say \"\"hi\"\", twice\"");
        assert_eq!(cell("Finance/a.ps1"), "\"Finance/a.ps1\"");
    }
    #[test]
    fn key_off_excludes_signed_from_ready_and_waiting_from_next() {
        use brigalow_core::{
            approvals::{Approval, Rule},
            intake::{Intake, State as IntakeState},
            rbac::Role,
        };
        use brigalow_store::approvals::Progress;

        let org = Uuid::from_u128(1);
        let project = Uuid::from_u128(2);
        let reviewer = Principal {
            org_id: org,
            actor: "alex".into(),
            roles: vec![Role::Approver],
            human: true,
            claims: Default::default(),
            scope: None,
            credential_owner: None,
            in_projects: Default::default(),
            groups: Default::default(),
        };
        let author = Principal {
            org_id: org,
            actor: "sam".into(),
            roles: vec![Role::Submitter],
            human: true,
            claims: Default::default(),
            scope: None,
            credential_owner: None,
            in_projects: Default::default(),
            groups: Default::default(),
        };
        let now = 1_798_156_800;
        let make_file = |n: u128, path: &str, state: &str, blocked_since: bool| {
            let id = Uuid::from_u128(n);
            let approval = (state == "awaiting_approval").then(|| {
                Approval::new(
                    Rule {
                        approvers: vec!["alex".into()],
                        required: 1,
                        ttl_seconds: 3600,
                    },
                    "sam".into(),
                    now,
                )
                .unwrap()
            });
            FolderFile {
                path: path.into(),
                settled: state == "signed",
                file: Ok(Listed {
                    intake: Intake {
                        id,
                        project,
                        principal: author.clone(),
                        name: path.into(),
                        sha256: "aa".repeat(32),
                        size: 42,
                        reference: None,
                        origin: None,
                        state: IntakeState::Submitted,
                        report: None,
                        verdict: None,
                        failure: None,
                        compared: None,
                        checked_by: None,
                        starts: None,
                    },
                    created_at: now - 60,
                    checked_at: Some(now - 30),
                    request: Some(Progress {
                        policy: Some("scripts-review".into()),
                        state: state.into(),
                        failure: None,
                        closed_at: (state == "signed").then_some(now),
                        approval,
                        decisions: vec![],
                    }),
                    deleted_at: None,
                    blocked_since,
                }),
            }
        };
        let off_signed = Uuid::from_u128(10);
        let on_signed = Uuid::from_u128(11);
        let blocked_signed = Uuid::from_u128(12);
        let off_waiting = Uuid::from_u128(13);
        let on_waiting = Uuid::from_u128(14);
        let files = vec![
            make_file(10, "Old-Signed.ps1", "signed", false),
            make_file(11, "Live-Signed.ps1", "signed", false),
            make_file(12, "Blocked-Signed.ps1", "signed", true),
            make_file(13, "Old-Waiting.ps1", "awaiting_approval", false),
            make_file(14, "Live-Waiting.ps1", "awaiting_approval", false),
        ];
        let key_off: HashSet<Uuid> = [off_signed, blocked_signed, off_waiting]
            .into_iter()
            .collect();

        let downloadable = ready(&files, &key_off);
        let paths: Vec<&str> = downloadable.iter().map(|r| r.path.as_str()).collect();
        assert_eq!(paths, ["Live-Signed.ps1"]);
        assert_eq!(downloadable[0].id, on_signed);

        assert!(!waits_for(&files[3], &reviewer, now, &key_off));
        assert!(waits_for(&files[4], &reviewer, now, &key_off));
        assert_eq!(
            files
                .iter()
                .find(|f| waits_for(f, &reviewer, now, &key_off))
                .and_then(|f| f.file.as_ref().ok().map(|l| l.intake.id)),
            Some(on_waiting)
        );

        let report = csv(
            files,
            &reviewer,
            now,
            &People::sample("alex", &[]),
            "https://brigalow.test",
            &key_off,
        );
        assert!(report.contains(
            "\"Old-Signed.ps1\",\"Signed\",\"Downloads stopped: signing key turned off\""
        ));
        assert!(report.contains(
            "\"Blocked-Signed.ps1\",\"Now blocked\",\"Don\u{2019}t use it. Open it to see why\""
        ));
        assert!(report.contains("\"Old-Waiting.ps1\",\"Needs review\",\"Can\u{2019}t be signed: signing key off or expired\""));
        assert!(!report.contains("\"Live-Signed.ps1\",\"Signed\",\"Downloads stopped"));
    }
    #[test]
    fn a_folder_name_is_always_safe_to_use_for_a_file() {
        assert_eq!(named("Finance scripts"), "Finance scripts");
        assert_eq!(named("  Finance\tscripts.  "), "Finance scripts");
        for odd in ["", "..", "a/b", "C:", "nul", "a\\b"] {
            assert_eq!(named(odd), "Folder", "{odd:?}");
        }
    }
    #[tokio::test]
    async fn the_zip_opens_and_keeps_its_folders() {
        let written = Written::default();
        let zip = zip::ZipWriter::new_stream(written.clone());
        let zip = write(
            zip,
            "Top/a/One.ps1".into(),
            Some(1_798_156_800),
            b"one".to_vec(),
        )
        .await;
        let zip = write(
            zip.unwrap(),
            "Top/B\u{fc}cher/Two.ps1".into(),
            None,
            b"two".to_vec(),
        );
        zip.await.unwrap().finish().unwrap();
        let mut read = zip::ZipArchive::new(std::io::Cursor::new(written.take())).unwrap();
        let names: Vec<_> = (0..read.len())
            .map(|i| read.by_index(i).unwrap().name().unwrap().to_string())
            .collect();
        assert_eq!(names, ["Top/a/One.ps1", "Top/B\u{fc}cher/Two.ps1"]);
        let mut one = read.by_index(0).unwrap();
        assert_eq!(one.last_modified().unwrap().year(), 2026);
        let mut text = String::new();
        std::io::Read::read_to_string(&mut one, &mut text).unwrap();
        assert_eq!(text, "one");
    }
    /// A tab that was closed in the middle must not hide which signed files can't be rolled out.
    #[test]
    fn at_fld_10_a_folder_somebody_gave_up_on_is_not_still_being_sent() {
        let mut folder = Folder {
            id: Uuid::nil(),
            project: Uuid::nil(),
            owner: "sam".into(),
            name: "Tools".into(),
            reference: None,
            created_at: 1_000,
            added_at: Some(2_000),
            expected: 9,
            sent_at: None,
            counts: Default::default(),
        };
        assert!(being_sent(&folder, 2_000 + SENDING - 1));
        assert!(!being_sent(&folder, 2_000 + SENDING));
        folder.sent_at = Some(2_001);
        assert!(!being_sent(&folder, 2_002));
    }
}
