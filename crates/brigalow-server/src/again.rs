//! Looks again at signed files each day, with the newest rules and list of malware.
use crate::{
    intake::{sees_all, takes_in},
    outcome::When,
    people::People,
    web::{self, WebError},
    AppState,
};
use askama::Template;
use axum::{
    extract::{Path, State},
    http::{header, HeaderMap, StatusCode},
    response::{Html, IntoResponse, Redirect, Response},
    Form,
};
use brigalow_core::{
    block_list::{covers, Refused},
    rbac::{Action, Principal},
};
use brigalow_crypto::{artifact, office, program};
use brigalow_store::{
    again::{Due, LaterFile, Look, Which},
    intake::Listed,
    within, Error, Tenant,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeSet, HashMap},
    sync::LazyLock,
    time::Duration,
};
use uuid::Uuid;

type Result<T> = std::result::Result<T, WebError>;
/// How big the files in one sandbox can be together. A bigger one goes by itself.
const MOST_BYTES: i64 = 8 * 1_048_576;

/// Which rules for Office files and programs this server has. Files are looked at again whenever they change.
static RULES: LazyLock<String> = LazyLock::new(|| {
    let mut hash = Sha256::new();
    hash.update(brigalow_core::macros::RULES);
    for part in office::RULES.iter().chain(&program::RULES) {
        hash.update(part);
    }
    format!("{:x}", hash.finalize())[..12].into()
});
/// How a turn at looking ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Turn {
    Nothing,
    /// There may be more.
    Looked,
    /// People are waiting for the same sandboxes.
    Busy,
}
/// Works out what a file is known by after it's signed, and keeps it.
pub(crate) async fn fingerprint(
    tenant: &Tenant,
    id: Uuid,
    name: String,
    content: Vec<u8>,
) -> std::result::Result<(), Error> {
    let value = tokio::task::spawn_blocking(move || artifact::fingerprint(&name, &content));
    let value = value.await.map_err(|_| Error::Invalid)?;
    let value = value.map_err(|_| Error::Invalid)?;
    tenant.save_fingerprint(id, value).await
}
/// Does that for files that an older version of Brigalow took in, and stops any that turn out to be the same as one a
/// person has stopped. An older server can still be finishing some while this one starts.
async fn fingerprints(state: &AppState, org: Uuid) -> std::result::Result<(), Error> {
    let tenant = state.store.tenant(org);
    for id in tenant.without_fingerprints().await? {
        if let Some((file, Some(content))) = tenant.intake(id).await? {
            match fingerprint(&tenant, id, file.intake.name, content).await {
                Err(Error::Invalid) => tracing::warn!(%id, "this file can't go on a block list"),
                done => done?,
            }
        }
    }
    tenant.stop_copies().await
}
/// Far longer than one look takes, but not for ever.
const LONGEST: Duration = Duration::from_secs(4 * 3600);
/// Runs until the server stops.
pub async fn run(state: AppState, org: Uuid) {
    loop {
        if let Err(why) = within(LONGEST, fingerprints(&state, org)).await {
            tracing::warn!(%why, "couldn't work out what some signed files are known by; will retry");
        }
        // New rules arrive with a new sandbox image, and that restarts the server. So this is soon enough.
        let looked = tokio::time::timeout(LONGEST, look(&state, org)).await;
        let wait = match looked.unwrap_or(Err("took_too_long")) {
            Ok(Turn::Looked) => Duration::from_secs(5),
            Ok(Turn::Busy) => Duration::from_secs(60),
            Ok(Turn::Nothing) => Duration::from_secs(600),
            Err(why) => {
                tracing::warn!(why, "couldn't look at signed files again; will retry");
                Duration::from_secs(900)
            }
        };
        tokio::time::sleep(wait).await;
    }
}
/// The list of malware is built into the sandbox, so it only gets newer when someone builds that again.
const OLD_LIST: i64 = 8;
/// When a scanner's list of malware is from, as it says itself: "ClamAV 1.4.6/28221/Thu Dec 24 06:26:25 2026".
fn list_from(said: &str) -> Option<i64> {
    let (_, date) = said.rsplit_once('/')?;
    let mut words = date.split([' ', ',']).filter(|w| !w.is_empty()).skip(1);
    let (month, day, time, year) = (words.next()?, words.next()?, words.next()?, words.next()?);
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let month = 1 + u8::try_from(MONTHS.iter().position(|m| *m == month)?).ok()?;
    let month = time::Month::try_from(month).ok()?;
    let date = time::Date::from_calendar_date(year.parse().ok()?, month, day.parse().ok()?).ok()?;
    let hour = time.split(':').next()?.parse().ok()?;
    Some(
        date.with_hms(hour, 0, 0)
            .ok()?
            .assume_utc()
            .unix_timestamp(),
    )
}
/// How many days old the list of malware was at the latest check, if that's too old. It's not how old it is now: if
/// nothing has been checked for a while, there may be a newer one that hasn't been used yet.
pub(crate) fn old_list(said: &[(String, i64)]) -> Option<i64> {
    let (said, at) = said.iter().max_by_key(|(_, at)| *at)?;
    let days = (at - list_from(said)?) / 86_400;
    (days >= OLD_LIST).then_some(days)
}
/// Which of the files that are due to look at together. Ones that didn't finish last time go in smaller groups, and
/// then alone, so one bad file can't keep the others from ever being looked at.
fn together(due: Vec<Due>, most: i64) -> Vec<Due> {
    let tries = due.first().map_or(0, |f| f.unfinished);
    let most = match tries {
        0 => most,
        1 => most.min(10),
        _ => 1,
    };
    let mut size = 0;
    let fits = |(n, file): &(i64, Due)| {
        size += file.size;
        file.unfinished == tries && *n < most && (*n == 0 || size <= MOST_BYTES)
    };
    (0..)
        .zip(due)
        .take_while(fits)
        .map(|(_, file)| file)
        .collect()
}
/// Looks at one sandbox's worth of files.
pub async fn look(state: &AppState, org: Uuid) -> std::result::Result<Turn, &'static str> {
    let service = state
        .intake
        .as_ref()
        .ok_or("intake_not_configured")?
        .clone();
    let (tenant, scanner) = (state.store.tenant(org), service.scanner.clone());
    let most = scanner.at_once();
    let all = tenant.due_again(most).await.map_err(|_| "database")?;
    let size = |due: &[Due]| -> usize {
        let sizes = due.iter().map(|f| usize::try_from(f.size).unwrap_or(0));
        sizes.sum()
    };
    let mut due = together(all.clone(), most);
    if due.is_empty() {
        return Ok(Turn::Nothing);
    }
    let mut spare = service.spare(size(&due));
    if spare.is_none() {
        // A big file needs the whole server. The small ones behind it don't have to wait for that.
        let small = all.into_iter().filter(|f| f.size <= MOST_BYTES).collect();
        due = together(small, most);
        spare = service.spare(size(&due)).filter(|_| !due.is_empty());
    }
    let Some(_spare) = spare else {
        return Ok(Turn::Busy);
    };
    let mut files = vec![];
    for file in &due {
        let found = tenant.intake(file.id).await.map_err(|_| "database")?;
        // It may have been deleted since.
        if let Some((_, Some(content))) = found {
            files.push((file.id, file.name.clone(), content));
        }
    }
    if files.is_empty() {
        return Ok(Turn::Looked);
    }
    let sent: Vec<(Uuid, String)> = due.iter().map(|f| (f.id, f.sha256.clone())).collect();
    let nonce = Uuid::new_v4();
    let answer = tokio::task::spawn_blocking(move || {
        let answer = scanner.again(nonce, &files)?;
        // The sandbox reads scripts. Brigalow reads Office files and programs itself, as it did when they arrived.
        let ours = files.iter().map(|(id, name, content)| {
            let read = crate::intake::looked(name, content);
            (*id, read.map(|(found, _)| found))
        });
        Ok((answer, ours.collect::<HashMap<_, _>>()))
    });
    let answer = answer
        .await
        .unwrap_or(Err("sandbox_failed"))
        .and_then(|(answer, ours)| answer.check(nonce, &sent).map(|()| (answer, ours)));
    let (answer, ours) = match answer {
        Ok(answer) => answer,
        Err("sandbox_busy") => return Ok(Turn::Busy),
        // The sandbox never got as far as the files, so this says nothing about them.
        Err(why)
            if why.starts_with("sandbox_start")
                || matches!(
                    why,
                    "sandbox_refused"
                        | "sandbox_identity"
                        | "sandbox_address"
                        | "sandbox_unreachable"
                        | "sandbox_too_old"
                ) =>
        {
            return Err(why)
        }
        // One of them may be why. They go in smaller groups next time.
        Err(why) => {
            for file in &due {
                let saved = tenant.save_again(file, Look::Unfinished, None).await;
                saved.map_err(|_| "database")?;
            }
            return Err(why);
        }
    };
    let kit = format!("{}, Brigalow {}", answer.kit, *RULES);
    let mut new = 0;
    for file in &due {
        let said = answer.files.iter().find(|a| a.id == file.id);
        let ours = ours.get(&file.id).and_then(|o| o.as_ref().ok());
        let look = match said {
            Some(said) if said.completed && ours.is_some() => Look::Finished(&kit),
            _ => Look::Unfinished,
        };
        let choice = takes_in(state, org, file.project).without_review;
        let ours = ours.map_or(&[][..], Vec::as_slice);
        let later = said.and_then(|s| s.later(&file.name, file.read, choice, &file.tried, ours));
        let saved = tenant.save_again(file, look, later.as_ref()).await;
        new += usize::from(saved.map_err(|_| "database")?);
    }
    if new > 0 {
        tracing::warn!(new, "signed files need another look");
    }
    Ok(Turn::Looked)
}
/// What a file's page says about something found since it was signed.
pub(crate) struct News {
    /// Nobody should use it any more.
    pub blocked: bool,
    /// Each thing that was found, and where.
    pub reasons: Vec<(Option<u32>, String)>,
    pub at: When,
    /// Who has read it since, whether that's the person looking, and when.
    pub read: Option<(String, bool, When)>,
    /// Why they said not to use it.
    pub stopped: Option<String>,
    /// Whether the person looking can say it's fine. They can stop it even after someone else has said that.
    pub can_read: bool,
    pub can_stop: bool,
    /// Goes back with their answer, so it only counts for what they were shown.
    pub found_at: i64,
}
/// `reviews` is whether they're one of the project's reviewers.
pub(crate) fn news(file: &LaterFile, p: &Principal, reviews: bool, people: &People) -> News {
    let reasons = file.later.reasons.iter();
    let can_stop = !file.blocked() && reviews && file.independent_of(&p.actor);
    News {
        blocked: file.blocked(),
        reasons: reasons
            .map(|r| (r.line, crate::intake::visible_line(&r.detail)))
            .collect(),
        at: When(file.found_at),
        read: file
            .read
            .as_ref()
            .map(|(who, at)| (people.full(who), *who == p.actor, When(*at))),
        stopped: file.stopped.clone(),
        can_read: can_stop && file.read.is_none(),
        can_stop,
        found_at: file.found_at,
    }
}
/// Whether this person can review files in a project: an approver, and one its policy names if it names any. One is
/// enough, even where a new upload would need two, because the file is already signed.
pub(crate) async fn reviews(
    state: &AppState,
    p: &Principal,
    project: Uuid,
) -> std::result::Result<bool, Error> {
    if !p.human || !p.allows(Action::Approve) {
        return Ok(false);
    }
    let service = state.intake.as_ref();
    let Some(policy) = service.and_then(|s| s.review_policy(p.org_id, project)) else {
        return Ok(false);
    };
    let policy = state
        .store
        .tenant(p.org_id)
        .policy_named(project, policy)
        .await?;
    let rule = policy.and_then(|policy| policy.approval);
    Ok(rule.is_some_and(|rule| rule.names(&p.actor)))
}
/// Whether this person reviews files in any of these projects.
pub(crate) async fn reviews_any(
    state: &AppState,
    p: &Principal,
    projects: impl IntoIterator<Item = Uuid>,
) -> std::result::Result<bool, Error> {
    for project in projects.into_iter().collect::<BTreeSet<_>>() {
        if reviews(state, p, project).await? {
            return Ok(true);
        }
    }
    Ok(false)
}
/// Which of these files were blocked after they were signed, by a threat list, a newer check or a reviewer.
pub(crate) async fn blocked(
    state: &AppState,
    org: Uuid,
    files: &[Uuid],
) -> std::result::Result<BTreeSet<Uuid>, Error> {
    let tenant = state.store.tenant(org);
    let feeds = crate::threats::of(&state.portal.threats, org);
    let late = crate::threats::late_among(&feeds, &tenant, Some(files), files.len()).await?;
    let mut blocked: BTreeSet<Uuid> = tenant.blocked_since(files).await?.into_iter().collect();
    blocked.extend(late.into_iter().map(|l| l.intake));
    Ok(blocked)
}
/// Marks files that were blocked after they were signed. Anything that loads files to show them goes through this, so
/// every page, report and answer says the same.
pub(crate) async fn mark<'a>(
    state: &AppState,
    org: Uuid,
    files: impl Iterator<Item = &'a mut Listed>,
) -> std::result::Result<(), Error> {
    let mut signed: Vec<&mut Listed> = files
        .filter(|l| crate::outcome::state(l) == "signed")
        .collect();
    if signed.is_empty() {
        return Ok(());
    }
    let ids: Vec<Uuid> = signed.iter().map(|l| l.intake.id).collect();
    let blocked = blocked(state, org, &ids).await?;
    for file in &mut signed {
        file.blocked_since = blocked.contains(&file.intake.id);
    }
    Ok(())
}
/// Every signed file that a threat list has named since.
pub(crate) async fn listed(state: &AppState, org: Uuid) -> std::result::Result<Vec<Uuid>, Error> {
    let feeds = crate::threats::of(&state.portal.threats, org);
    let tenant = state.store.tenant(org);
    let late = crate::threats::late_among(&feeds, &tenant, None, 100_000).await?;
    Ok(late.into_iter().map(|l| l.intake).collect())
}
/// How many files need a reviewer, and how many were blocked lately, for people who can see everyone's.
pub(crate) async fn counts(
    state: &AppState,
    p: &Principal,
) -> std::result::Result<(i64, i64), Error> {
    if !sees_all(p) {
        return Ok((0, 0));
    }
    let looked = state.store.tenant(p.org_id).looked_again().await?;
    Ok((looked.unread, looked.blocked))
}
/// Whether this person can stop a signed file: an administrator, one of the project's reviewers, or whoever uploaded it.
/// Stopping only ever takes something away, so it can be their own.
pub(crate) async fn may_stop(
    state: &AppState,
    p: &Principal,
    project: Uuid,
    uploader: &str,
    owner: Option<&str>,
) -> std::result::Result<bool, Error> {
    Ok(p.human
        && (p.allows(Action::ManageIdentity)
            || uploader == p.actor
            || owner == Some(&p.actor)
            || reviews(state, p, project).await?))
}
/// Stops a signed file, and every signed copy of it, for someone who can stop them all. That includes ones still waiting
/// for a reviewer, so nobody can use this to hold up someone else's.
async fn halt(state: &AppState, p: &Principal, id: Uuid, reason: &str) -> Result<Response> {
    let page = format!("/orgs/{}/scripts/{id}", p.org_id);
    let tenant = state.store.tenant(p.org_id);
    for (project, uploader, owner) in tenant.copies(id).await? {
        if !may_stop(state, p, project, &uploader, owner.as_deref()).await? {
            return refuse(
                page,
                "Ask an administrator to stop it",
                "Nothing was changed. Someone else has uploaded the same file, and stopping it would stop theirs too.",
            );
        }
    }
    match tenant.stop_signed(&p.actor, id, reason).await {
        Ok(()) => Ok(Redirect::to(&page).into_response()),
        Err(Error::Conflict) => refuse(
            page,
            "Nothing was changed",
            "This file is already blocked, or it was never signed. Go back to see how it is now.",
        ),
        Err(other) => Err(other.into()),
    }
}
#[derive(Deserialize)]
pub struct StopForm {
    csrf: String,
    #[serde(default)]
    reason: String,
}
/// Stops one signed file, whoever approved it.
pub async fn stop(
    State(state): State<AppState>,
    Path((org, id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
    Form(form): Form<StopForm>,
) -> Result<Response> {
    web::check_origin(&state, &headers)?;
    let session = web::session(&state, &headers, org).await?;
    web::csrf(&session, Some(&form.csrf))?;
    let p = &session.principal;
    let listed = crate::intake::visible(&state, p, id).await?;
    let from = &listed.intake.principal;
    let owner = from.credential_owner.as_deref();
    if !may_stop(&state, p, listed.intake.project, &from.actor, owner).await? {
        return Err(WebError(StatusCode::FORBIDDEN));
    }
    let page = format!("/orgs/{org}/scripts/{id}");
    // Kept for good in the audit log, so nothing that could disguise what it says.
    let Some(reason) = crate::people::clean(&form.reason, 1000) else {
        return refuse(page, "Say why", SAY_WHY);
    };
    // One that's approved and waiting for a service hasn't been signed, so there's nothing to block. It's closed instead.
    let tenant = state.store.tenant(org);
    match tenant.stop_waiting(&p.actor, id, &reason).await {
        Ok(request) => {
            state.notifications.finished(&tenant, &request);
            return Ok(Redirect::to(&page).into_response());
        }
        // It was signed, now or long ago.
        Err(Error::Conflict | Error::NotFound) => {}
        Err(other) => return Err(other.into()),
    }
    halt(&state, p, id, &reason).await
}
const SAY_WHY: &str = "Nothing was changed. Whoever uploaded it needs to know what\u{2019}s wrong, and the reason goes in the audit log.";
fn refuse(page: String, heading: &'static str, advice: &'static str) -> Result<Response> {
    let page = web::ErrorTemplate {
        heading,
        advice: advice.into(),
        support: None,
        actions: vec![(page, "Go back to the file")],
    };
    let page = page.render().map(Html);
    let page = page.map_err(|_| WebError(StatusCode::INTERNAL_SERVER_ERROR))?;
    Ok((StatusCode::UNPROCESSABLE_ENTITY, page).into_response())
}
/// The ones that a block list can name.
pub(crate) fn refused(files: &[(String, Option<Vec<u8>>)]) -> Vec<Refused> {
    let on = |(name, hash): &(String, Option<Vec<u8>>)| {
        let hash = hash.as_deref()?.try_into().ok()?;
        let name = name.clone();
        covers(&name).then_some(Refused { name, hash })
    };
    files.iter().filter_map(on).collect()
}
/// Every file nobody should use any more, as a policy that makes Windows refuse them. See `brigalow_core::block_list`.
pub async fn block_list(
    State(state): State<AppState>,
    Path(org): Path<Uuid>,
    headers: HeaderMap,
) -> Result<Response> {
    let session = web::session(&state, &headers, org).await?;
    let p = &session.principal;
    if !crate::intake::enabled(&state, org) {
        return Err(WebError(StatusCode::NOT_FOUND));
    }
    if !p.allows(Action::Audit) {
        return Err(WebError(StatusCode::FORBIDDEN));
    }
    let tenant = state.store.tenant(org);
    fingerprints(&state, org).await?;
    let files = tenant.blocked_files(&listed(&state, org).await?).await?;
    let refused = refused(&files);
    let details =
        serde_json::json!({ "files": refused.len(), "left_out": files.len() - refused.len() });
    tenant
        .record(&p.actor, "script.block_list", &org.to_string(), details)
        .await?;
    let policy = brigalow_core::block_list::policy(org, crate::auth::now(), &refused);
    let headers = [
        (header::CONTENT_TYPE, "application/xml; charset=utf-8"),
        (
            header::CONTENT_DISPOSITION,
            "attachment; filename=\"brigalow-block-list.xml\"",
        ),
    ];
    Ok((headers, policy).into_response())
}
#[derive(Deserialize)]
pub struct ReadForm {
    csrf: String,
    #[serde(rename = "do")]
    action: String,
    /// When what they were shown was found.
    found: i64,
    #[serde(default)]
    reason: String,
}
/// A reviewer has read a file nobody read before it was signed. They say it's fine, or why nobody should use it.
pub async fn read(
    State(state): State<AppState>,
    Path((org, id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
    Form(form): Form<ReadForm>,
) -> Result<Response> {
    web::check_origin(&state, &headers)?;
    let session = web::session(&state, &headers, org).await?;
    web::csrf(&session, Some(&form.csrf))?;
    if !session.principal.allows(Action::Approve) {
        return Err(WebError(StatusCode::FORBIDDEN));
    }
    let page = format!("/orgs/{org}/scripts/{id}");
    let reason = match form.action.as_str() {
        "fine" => {
            crate::confirm::needed(&session)?;
            None
        }
        // Kept for good in the audit log, so nothing that could disguise what it says.
        "stop" => match crate::people::clean(&form.reason, 1000) {
            Some(reason) => Some(reason),
            None => return refuse(page, "Say why", SAY_WHY),
        },
        _ => return Err(WebError(StatusCode::BAD_REQUEST)),
    };
    let (tenant, p) = (state.store.tenant(org), &session.principal);
    let file = tenant.found_later(Which::One(id)).await?.pop();
    let file = file.ok_or(WebError(StatusCode::NOT_FOUND))?;
    // As for any other decision: never someone's own upload, and only the project's reviewers.
    if !reviews(&state, p, file.project).await? || !file.independent_of(&p.actor) {
        return Err(WebError(StatusCode::FORBIDDEN));
    }
    if let Some(reason) = reason {
        return halt(&state, p, id, &reason).await;
    }
    match tenant.read_later(&p.actor, id, form.found).await {
        Ok(()) => Ok(Redirect::to(&page).into_response()),
        Err(Error::Conflict) => refuse(
            page,
            "Your answer wasn\u{2019}t saved",
            "Someone else has already decided about this file, Brigalow has found something new in it, or its copy has been deleted. Go back to see how it is now.",
        ),
        Err(other) => Err(other.into()),
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn due(files: &[(i64, i32)]) -> Vec<Due> {
        let file = |(size, unfinished): &(i64, i32)| Due {
            id: Uuid::new_v4(),
            name: "a.ps1".into(),
            project: Uuid::nil(),
            sha256: String::new(),
            size: *size,
            read: false,
            tried: vec![],
            unfinished: *unfinished,
            seen: None,
        };
        files.iter().map(file).collect()
    }
    #[test]
    fn an_old_list_of_malware_is_noticed() {
        // 24 December 2026, 06:00 UTC. The first is from the live site.
        const LISTED: i64 = 1_798_092_000;
        let engine = "ClamAV 1.4.6/28221/Thu Dec 24 06:26:25 2026";
        let kit = format!("rules 0123456789ab, {engine}, Brigalow 0123456789ab");
        for said in [engine, &kit] {
            assert_eq!(list_from(said), Some(LISTED), "{said}");
        }
        assert_eq!(
            list_from("ClamAV 1.4.6/1/Tue Dec  1 06:26:25 2026"),
            Some(LISTED - 23 * 86_400)
        );
        for said in [
            "",
            "ClamAV",
            "ClamAV 1.4.6",
            "test/",
            "a/b/Thu Foo 24 06:26:25 2026",
            "a/b/Thu Feb 30 06:26:25 2026",
        ] {
            assert_eq!(list_from(said), None, "{said}");
        }
        let after = |days: i64| (engine.to_string(), LISTED + days * 86_400);
        assert_eq!(old_list(&[]), None);
        assert_eq!(old_list(&[after(7)]), None);
        assert_eq!(old_list(&[after(8)]), Some(8));
        // Only the latest check counts, whichever kind it was.
        let newer = "ClamAV 1.4.6/28240/Tue Jan 12 06:26:25 2027".to_string();
        assert_eq!(old_list(&[after(12), (newer, LISTED + 20 * 86_400)]), None);
        assert_eq!(old_list(&[after(20), after(3)]), Some(20));
    }
    #[test]
    fn one_bad_file_cant_hold_up_the_rest() {
        let of = |files: &[(i64, i32)]| together(due(files), 100).len();
        assert_eq!(of(&[]), 0);
        assert_eq!(of(&[(1, 0); 150]), 100);
        // After a failure they go in smaller groups, and then alone. They never go with ones that haven't failed.
        assert_eq!(of(&[(1, 1); 150]), 10);
        assert_eq!(of(&[(1, 2); 150]), 1);
        assert_eq!(of(&[(1, 0), (1, 0), (1, 1), (1, 0)]), 2);
        // A big one goes by itself, and nothing is ever too big to be looked at.
        assert_eq!(of(&[(50 << 20, 0), (1, 0)]), 1);
        assert_eq!(of(&[(1, 0), (50 << 20, 0)]), 1);
        assert_eq!(together(due(&[(1, 0); 150]), 20).len(), 20);
        assert_eq!(together(due(&[(1, 1); 150]), 5).len(), 5);
    }
}
