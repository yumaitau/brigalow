//! The Retention page: how long uploaded files are kept. Administrators choose, auditors can look, and the
//! database does the enforcing.
use crate::{
    intake::about,
    outcome::When,
    threats::thousands,
    web::{self, Result, WebError},
    AppState,
};
use askama::Template;
use axum::{
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{Html, IntoResponse, Redirect, Response},
    Form,
};
use brigalow_core::rbac::Action;
use brigalow_store::identity::Credential;
use brigalow_store::owners::MOST_MONTHS;
use brigalow_store::retention::{Hold, Retention, Stored, LEAST_DAYS, MOST_DAYS};
use serde::Deserialize;
use uuid::Uuid;

pub(crate) fn period(days: Option<i64>) -> String {
    days.map_or("kept for good".into(), |d| format!("kept for {d} days"))
}
fn files(count: i64) -> String {
    match count {
        1 => "1 file".into(),
        n => format!("{} files", thousands(n)),
    }
}
pub(crate) enum Now {
    /// Nothing is ever deleted.
    Never,
    Starts(When),
    Running,
}
pub(crate) struct Row {
    pub label: &'static str,
    pub count: String,
    pub size: String,
    pub period: String,
}
#[derive(Template)]
#[template(path = "retention.html")]
pub(crate) struct RetentionTemplate {
    pub shell: web::Shell,
    pub can_change: bool,
    pub now: Now,
    /// How much is old enough to go already.
    pub due: Option<String>,
    pub rows: [Row; 3],
    pub changed: Option<(String, When)>,
    /// What's in the boxes, which may be something that couldn't be saved.
    pub signed: String,
    pub other: String,
    /// What's wrong with each box, if anything.
    pub signed_error: Option<String>,
    pub other_error: Option<String>,
    pub saved: bool,
    pub emails: bool,
    pub holds: Vec<HoldRow>,
    pub review: Review,
}
/// How often owners have to say that their signed files are still needed.
#[derive(Default)]
pub(crate) struct Review {
    /// What's in the box, which may be something that couldn't be saved.
    pub months: String,
    /// What's in use.
    pub chosen: Option<i32>,
    pub changed: Option<(String, When)>,
    pub error: Option<String>,
    pub saved: bool,
    /// How many files are due soon, and how many are overdue.
    pub soon: i64,
    pub overdue: i64,
}
pub(crate) struct HoldRow {
    pub file: Uuid,
    pub name: String,
    pub reason: String,
    pub who: String,
    pub at: When,
    pub ends: Option<When>,
}
pub(crate) async fn holds(
    tenant: &brigalow_store::Tenant,
    viewer: &str,
    file: Option<Uuid>,
) -> Result<Vec<HoldRow>> {
    let holds = tenant.holds(file).await?;
    let actors = holds.iter().map(|h| h.changed_by.as_str());
    let people = crate::people::People::load(tenant, viewer, actors).await?;
    let row = |h: Hold| HoldRow {
        file: h.file,
        who: people.full(&h.changed_by),
        name: h.name,
        reason: h.reason,
        at: When(h.changed_at),
        ends: h.ends_at.map(When),
    };
    Ok(holds.into_iter().map(row).collect())
}
#[derive(Deserialize)]
pub struct HoldForm {
    csrf: String,
    #[serde(rename = "do")]
    action: String,
    #[serde(default)]
    reason: String,
}
/// Puts one file on hold, or ends its hold.
pub async fn hold(
    State(state): State<AppState>,
    Path((org, id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
    Form(form): Form<HoldForm>,
) -> Result<Response> {
    web::check_origin(&state, &headers)?;
    let session = web::session(&state, &headers, org).await?;
    web::csrf(&session, Some(&form.csrf))?;
    if !session.principal.allows(Action::ManageIdentity) {
        return Err(WebError(StatusCode::FORBIDDEN));
    }
    let held = match form.action.as_str() {
        "hold" => true,
        "end" => false,
        _ => return Err(WebError(StatusCode::BAD_REQUEST)),
    };
    let back = format!("/orgs/{org}/scripts/{id}");
    let refuse = |heading: &'static str, advice: &'static str| {
        let page = web::ErrorTemplate {
            marking: state.portal.marking,
            heading,
            advice: advice.into(),
            support: None,
            actions: vec![(back.clone(), "Go back to the file")],
        };
        let page = page.render().map(Html);
        let page = page.map_err(|_| WebError(StatusCode::INTERNAL_SERVER_ERROR))?;
        Ok((StatusCode::UNPROCESSABLE_ENTITY, page).into_response())
    };
    // Kept for good in the audit log, so nothing that could disguise what it says.
    let Some(reason) = crate::people::clean(&form.reason, 500) else {
        return refuse(
            "Say why",
            "Nothing was changed. The reason goes in the audit log, so people can check it later.",
        );
    };
    let tenant = state.store.whole(org, brigalow_store::Why::Retention);
    match tenant
        .set_hold(&session.principal.actor, id, held, &reason)
        .await
    {
        Ok(()) => Ok(Redirect::to(&back).into_response()),
        Err(brigalow_store::Error::Conflict) => refuse(
            "Nothing was changed",
            "Someone else has just changed this file\u{2019}s hold, or the file has been deleted. Go back to see how it is now.",
        ),
        Err(other) => Err(other.into()),
    }
}
pub(crate) fn view(
    shell: web::Shell,
    can_change: bool,
    chosen: Option<&Retention>,
    stored: &Stored,
    now: i64,
) -> RetentionTemplate {
    let days = |pick: fn(&Retention) -> Option<i32>| chosen.and_then(pick);
    let (signed, other) = (days(|r| r.signed_days), days(|r| r.other_days));
    let starts = chosen.map_or(0, |r| r.starts_at);
    let typed = |d: Option<i32>| d.map(|d| d.to_string()).unwrap_or_default();
    let row = |label, count, bytes, period| Row {
        label,
        count: thousands(count),
        size: about(bytes),
        period,
    };
    let upper = |text: String| text.replacen('k', "K", 1);
    RetentionTemplate {
        shell,
        can_change,
        now: if signed.or(other).is_none() {
            Now::Never
        } else if starts > now {
            Now::Starts(When(starts))
        } else {
            Now::Running
        },
        due: (stored.due > 0)
            .then(|| format!("{} ({})", files(stored.due), about(stored.due_bytes))),
        rows: [
            row(
                "Signed",
                stored.signed,
                stored.signed_bytes,
                upper(period(signed.map(i64::from))),
            ),
            row(
                "Not signed",
                stored.other,
                stored.other_bytes,
                upper(period(other.map(i64::from))),
            ),
            row(
                "Still being checked or reviewed",
                stored.open,
                stored.open_bytes,
                "Never deleted".into(),
            ),
        ],
        changed: None,
        signed: typed(signed),
        other: typed(other),
        signed_error: None,
        other_error: None,
        saved: false,
        emails: false,
        holds: vec![],
        review: Review::default(),
    }
}
#[derive(Default, Deserialize)]
pub struct PageQuery {
    #[serde(default)]
    saved: bool,
    #[serde(default)]
    review: bool,
}
async fn load(state: &AppState, org: Uuid, session: &Credential) -> Result<RetentionTemplate> {
    let p = &session.principal;
    if !p.allows(Action::Audit) || state.intake.is_none() {
        return Err(WebError(StatusCode::FORBIDDEN));
    }
    let tenant = state.store.whole(org, brigalow_store::Why::Retention);
    let chosen = tenant.retention().await?;
    let shell = web::Shell::load(state, org, session, "retention").await?;
    let now = crate::auth::now();
    let can_change = p.allows(Action::ManageIdentity);
    let mut page = view(
        shell,
        can_change,
        chosen.as_ref(),
        &tenant.stored().await?,
        now,
    );
    page.emails = crate::mail::of(state, org).is_some();
    page.holds = holds(&tenant, &p.actor, None).await?;
    if let Some(r) = &chosen {
        let actors = std::iter::once(r.changed_by.as_str());
        let people = crate::people::People::load(&tenant, &p.actor, actors).await?;
        page.changed = Some((people.mention(&r.changed_by), When(r.changed_at)));
    }
    if let Some(r) = tenant.review_period().await? {
        let actors = std::iter::once(r.changed_by.as_str());
        let people = crate::people::People::load(&tenant, &p.actor, actors).await?;
        let listed = crate::again::listed(state, org).await?;
        let counts = tenant
            .due_counts(brigalow_store::owners::Whose::Everyone, &listed)
            .await?;
        page.review = Review {
            months: r.months.map(|m| m.to_string()).unwrap_or_default(),
            chosen: r.months,
            changed: Some((people.mention(&r.changed_by), When(r.changed_at))),
            soon: counts.soon,
            overdue: counts.overdue,
            ..Default::default()
        };
    }
    Ok(page)
}
fn html(page: &RetentionTemplate) -> Result<Html<String>> {
    page.render()
        .map(Html)
        .map_err(|_| WebError(StatusCode::INTERNAL_SERVER_ERROR))
}
pub async fn page(
    State(state): State<AppState>,
    Path(org): Path<Uuid>,
    Query(query): Query<PageQuery>,
    headers: HeaderMap,
) -> Result<Html<String>> {
    let session = web::session(&state, &headers, org).await?;
    let mut page = load(&state, org, &session).await?;
    page.saved = query.saved;
    page.review.saved = query.review;
    html(&page)
}
#[derive(Deserialize)]
pub struct ChangeForm {
    csrf: String,
    #[serde(default)]
    signed: String,
    #[serde(default)]
    other: String,
}
pub(crate) fn wrong(files: &str) -> String {
    let most = thousands(MOST_DAYS.into());
    format!("Days to keep {files} must be a whole number from {LEAST_DAYS} to {most}.")
}
/// An empty box keeps files for good.
fn days(typed: &str) -> std::result::Result<Option<i32>, ()> {
    let typed = typed.trim().replace(',', "");
    match typed.as_str() {
        "" => Ok(None),
        typed if typed.bytes().all(|b| b.is_ascii_digit()) => match typed.parse() {
            Ok(d) if (LEAST_DAYS..=MOST_DAYS).contains(&d) => Ok(Some(d)),
            _ => Err(()),
        },
        _ => Err(()),
    }
}
pub async fn change(
    State(state): State<AppState>,
    Path(org): Path<Uuid>,
    headers: HeaderMap,
    Form(form): Form<ChangeForm>,
) -> Result<Response> {
    web::check_origin(&state, &headers)?;
    let session = web::session(&state, &headers, org).await?;
    web::csrf(&session, Some(&form.csrf))?;
    if !session.principal.allows(Action::ManageIdentity) || state.intake.is_none() {
        return Err(WebError(StatusCode::FORBIDDEN));
    }
    let (signed, other) = (days(&form.signed), days(&form.other));
    let (Ok(signed), Ok(other)) = (signed, other) else {
        let mut page = load(&state, org, &session).await?;
        page.signed_error = signed.is_err().then(|| wrong("signed files"));
        page.other_error = other
            .is_err()
            .then(|| wrong("files that weren\u{2019}t signed"));
        page.signed = form.signed.chars().take(20).collect();
        page.other = form.other.chars().take(20).collect();
        return Ok((StatusCode::UNPROCESSABLE_ENTITY, html(&page)?).into_response());
    };
    // Emptying both boxes stops anything being deleted, and that never waits.
    if signed.or(other).is_some() {
        crate::confirm::needed(&session)?;
    }
    state
        .store
        .acting_for(&session.principal)
        .set_retention(&session.principal.actor, signed, other)
        .await?;
    Ok(Redirect::to(&format!("/orgs/{org}/retention?saved=true")).into_response())
}
#[derive(Deserialize)]
pub struct ReviewForm {
    csrf: String,
    #[serde(default)]
    months: String,
}
/// An empty box asks nobody.
fn months(typed: &str) -> std::result::Result<Option<i32>, ()> {
    match typed.trim() {
        "" => Ok(None),
        typed if typed.bytes().all(|b| b.is_ascii_digit()) => match typed.parse() {
            Ok(m) if (1..=MOST_MONTHS).contains(&m) => Ok(Some(m)),
            _ => Err(()),
        },
        _ => Err(()),
    }
}
/// How often owners are asked. Unlike deleting, this takes nothing away and can be changed back at any time. So it starts straight
/// away, and doesn't need a second person or a fresh sign-in.
pub async fn review(
    State(state): State<AppState>,
    Path(org): Path<Uuid>,
    headers: HeaderMap,
    Form(form): Form<ReviewForm>,
) -> Result<Response> {
    web::check_origin(&state, &headers)?;
    let session = web::session(&state, &headers, org).await?;
    web::csrf(&session, Some(&form.csrf))?;
    if !session.principal.allows(Action::ManageIdentity) || state.intake.is_none() {
        return Err(WebError(StatusCode::FORBIDDEN));
    }
    let Ok(chosen) = months(&form.months) else {
        let mut page = load(&state, org, &session).await?;
        page.review.error = Some(format!(
            "Months must be a whole number from 1 to {MOST_MONTHS}, or empty to ask nobody."
        ));
        page.review.months = form.months.chars().take(20).collect();
        return Ok((StatusCode::UNPROCESSABLE_ENTITY, html(&page)?).into_response());
    };
    let tenant = state.store.acting_for(&session.principal);
    tenant
        .set_review_period(&session.principal.actor, chosen)
        .await?;
    // It's saved. If this part fails, it's tried again within the hour.
    if let Err(why) = crate::owners::refresh(&state, org).await {
        tracing::warn!(%why, "couldn't work out which signed files are due after a change; will retry");
    }
    Ok(Redirect::to(&format!("/orgs/{org}/retention?review=true#review")).into_response())
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn at_own_03_only_whole_months_are_accepted() {
        assert_eq!(months(" "), Ok(None));
        assert_eq!(months(" 12 "), Ok(Some(12)));
        assert_eq!((months("1"), months("36")), (Ok(Some(1)), Ok(Some(36))));
        for wrong in ["0", "37", "-1", "+6", "1.5", "6 months", "99999999999"] {
            assert_eq!(months(wrong), Err(()), "{wrong}");
        }
    }
    #[test]
    fn at_ret_01_only_sensible_periods_are_accepted() {
        assert_eq!(days(""), Ok(None));
        assert_eq!(days("  "), Ok(None));
        assert_eq!(days("+90"), Err(()));
        assert_eq!(days(" 90 "), Ok(Some(90)));
        assert_eq!(days("7"), Ok(Some(7)));
        assert_eq!(days("36,500"), Ok(Some(36_500)));
        for wrong in ["6", "0", "-30", "36501", "90 days", "1.5", "99999999999"] {
            assert_eq!(days(wrong), Err(()), "{wrong}");
        }
    }
    #[test]
    fn at_ret_01_a_file_goes_after_its_period_but_never_before_the_change_starts() {
        let r = Retention {
            signed_days: Some(90),
            other_days: None,
            changed_by: "priya".into(),
            changed_at: 1_000_000,
            starts_at: 1_086_400,
        };
        assert_eq!(r.until(true, 1_000_000), Some(1_000_000 + 90 * 86_400));
        assert_eq!(r.until(true, 0), Some(90 * 86_400));
        assert_eq!(r.until(true, -90 * 86_400), Some(1_086_400));
        assert_eq!(r.until(false, 0), None);
    }
}
