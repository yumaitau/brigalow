//! The register of signed files: every one, who approved it, or that nobody read it.
use crate::{
    intake::{self, Status},
    log::{cell, Period},
    outcome::When,
    people::People,
    web::{self, Shell, WebError},
    AppState,
};
use askama::Template;
use axum::{
    body::{Body, Bytes},
    extract::{Path, Query, State},
    http::{header, HeaderMap, StatusCode},
    response::{Html, IntoResponse, Response},
};
use brigalow_core::{
    approvals::Decision,
    rbac::{Action, Principal},
};
use brigalow_store::{
    register::{Find, SignedFile, Since, Versions},
    Why,
};
use serde::Deserialize;
use serde_json::Value;
use uuid::Uuid;

type Result<T> = std::result::Result<T, WebError>;
const PAGE: i64 = 50;
/// Who read it before it was signed.
#[derive(Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Read {
    #[default]
    All,
    /// A person approved it.
    Yes,
    /// It passed every check, so nobody had to.
    No,
    /// Nobody read it, and now a reviewer should.
    Review,
    /// Nobody should use it any more.
    Blocked,
    /// Its owner has to say within two weeks that it's still needed.
    Due,
    /// Nobody has said so in time.
    Overdue,
}
impl Read {
    const EVERY: [(Self, &'static str, &'static str); 7] = [
        (Self::All, "all", "Everything"),
        (Self::Yes, "yes", "Approved by a person"),
        (Self::No, "no", "Automatic checks only"),
        (Self::Review, "review", "Needs a reviewer"),
        (Self::Blocked, "blocked", "Now blocked"),
        (Self::Due, "due", "Due soon"),
        (Self::Overdue, "overdue", "Overdue"),
    ];
    /// The ones to choose from. Nothing is ever due if the organisation hasn't set a period.
    fn groups(self, asks: bool) -> Vec<Group> {
        let shown = Self::EVERY
            .into_iter()
            .filter(|(r, ..)| asks || *r == self || !matches!(r, Self::Due | Self::Overdue));
        let group = |(choice, name, label): (Self, _, _)| Group {
            name,
            label,
            current: choice == self,
        };
        shown.map(group).collect()
    }
    fn choice(self) -> Option<bool> {
        match self {
            Self::Yes => Some(true),
            Self::No => Some(false),
            Self::All | Self::Review | Self::Blocked | Self::Due | Self::Overdue => None,
        }
    }
    fn since(self) -> Option<Since> {
        match self {
            Self::Review => Some(Since::Review),
            Self::Blocked => Some(Since::Blocked),
            Self::All | Self::Yes | Self::No | Self::Due | Self::Overdue => None,
        }
    }
}
/// Only `no` means anything, so a link can't ask for something that isn't there.
#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Timestamp {
    No,
}
#[derive(Clone, Deserialize)]
pub struct RegisterQuery {
    #[serde(default)]
    read: Read,
    #[serde(default)]
    q: String,
    key: Option<Uuid>,
    timestamp: Option<Timestamp>,
    /// Only files with the code of this one.
    code: Option<Uuid>,
    /// And only with these lines of it, such as `3, 12-14`.
    #[serde(default)]
    lines: String,
    /// Part of the owner's name or sign-in name, `me`, or `none` for files that nobody can look after.
    #[serde(default)]
    owner: String,
    /// One person's key, from their page. A name or an address can be part of somebody else's.
    #[serde(default)]
    person: String,
    /// Whether an administrator is choosing files to hand over.
    #[serde(default)]
    choose: String,
    /// How many they've just handed over.
    #[serde(default)]
    handed: String,
    after: Option<Uuid>,
    #[serde(flatten)]
    period: Period,
}
impl RegisterQuery {
    fn lines(&self) -> String {
        self.lines.trim().into()
    }
    async fn find(&self, state: &AppState, p: &Principal) -> Result<Find> {
        let text = searched(&self.q);
        Ok(Find {
            // Someone who only uploads sees their own files, as everywhere else.
            submitter: intake::whose(p).map(String::from),
            text: (!text.is_empty()).then_some(text),
            read: self.read.choice(),
            key: self.key,
            unstamped: self.timestamp.is_some(),
            since: self.read.since(),
            listed: crate::again::listed(state, p.org_id).await?,
            from: self.period.from(),
            to: self.period.to(),
            only: None,
        })
    }
    /// The same, and only the files with one file's code, if that's what they asked for.
    async fn find_code(
        &self,
        state: &AppState,
        p: &Principal,
        longest: std::time::Duration,
    ) -> Result<(Find, Option<intake::SameCode>)> {
        let mut find = self.find(state, p).await?;
        let same = match self.code {
            Some(id) => Some(intake::same_code(state, p, id, &self.lines(), longest).await?),
            None => None,
        };
        find.only = same.as_ref().map(|s| s.files.clone());
        for only in [
            Box::pin(self.owned(state, p)).await?,
            Box::pin(self.due(state, p, &find)).await?,
        ]
        .into_iter()
        .flatten()
        {
            find.only = Some(match find.only.take() {
                None => only,
                Some(before) => {
                    let only: std::collections::HashSet<Uuid> = only.into_iter().collect();
                    before.into_iter().filter(|id| only.contains(id)).collect()
                }
            });
        }
        Ok((find, same))
    }
    fn owner(&self) -> String {
        self.owner.trim().chars().take(200).collect()
    }
    /// Typing an owner replaces the person.
    fn person(&self) -> &str {
        match self.owner().is_empty() {
            true => self.person.trim(),
            false => "",
        }
    }
    /// Whom their key belongs to.
    async fn whose(
        &self,
        state: &AppState,
        p: &Principal,
    ) -> Result<Option<brigalow_store::access::User>> {
        if self.person().is_empty() {
            return Ok(None);
        }
        let users = state.store.acting_for(p).users().await?;
        let mut users = users.into_iter();
        Ok(users.find(|u| crate::auth::hash(&u.actor) == self.person()))
    }
    /// The files of the owner they asked for.
    async fn owned(&self, state: &AppState, p: &Principal) -> Result<Option<Vec<Uuid>>> {
        let tenant = state.store.acting_for(p);
        Ok(match self.owner().to_lowercase().as_str() {
            "" if !self.person().is_empty() => {
                let user = self.whose(state, p).await?;
                let user = user.ok_or(WebError(StatusCode::NOT_FOUND))?;
                let files = tenant.owned(&[user.actor]).await?;
                // Somebody in a team hears nothing about a person who looks after nothing of theirs, not even that they're here.
                if files.is_empty() && p.only_in_projects() {
                    return Err(WebError(StatusCode::NOT_FOUND));
                }
                Some(files)
            }
            "" => None,
            "me" => Some(tenant.owned(std::slice::from_ref(&p.actor)).await?),
            "none" => {
                let keepers = crate::owners::keepers(p.org_id, &tenant.users().await?);
                // The list itself leaves out what they can't see.
                let all = state.store.whole(p.org_id, Why::StillNeeded);
                Some(all.unowned(&keepers).await?)
            }
            text => Some(tenant.owned(&tenant.people_like(text).await?).await?),
        })
    }
    async fn due(&self, state: &AppState, p: &Principal, find: &Find) -> Result<Option<Vec<Uuid>>> {
        let overdue = match self.read {
            Read::Due => false,
            Read::Overdue => true,
            _ => return Ok(None),
        };
        let tenant = state.store.acting_for(p);
        Ok(Some(tenant.due_files(overdue, &find.listed).await?))
    }
    /// The search, without which group is showing or which page, to carry into a link.
    fn carry(&self) -> String {
        self.carry_with(self.period.query())
    }
    fn carry_with(&self, dates: String) -> String {
        let mut query = url::form_urlencoded::Serializer::new(dates);
        if !self.q.trim().is_empty() {
            query.append_pair("q", self.q.trim());
        }
        if let Some(key) = self.key {
            query.append_pair("key", &key.to_string());
        }
        if self.timestamp.is_some() {
            query.append_pair("timestamp", "no");
        }
        if let Some(code) = self.code {
            query.append_pair("code", &code.to_string());
            if !self.lines().is_empty() {
                query.append_pair("lines", &self.lines());
            }
        }
        if !self.owner().is_empty() {
            query.append_pair("owner", &self.owner());
        }
        if !self.person().is_empty() {
            query.append_pair("person", self.person());
        }
        if self.choose == "true" {
            query.append_pair("choose", "true");
        }
        query.finish()
    }
}
pub(crate) struct Entry {
    pub id: Uuid,
    pub name: String,
    pub path: Option<String>,
    /// The folder or build it came in: its ID and its name.
    pub source: Option<(Uuid, String)>,
    pub signed: Option<When>,
    /// Nobody, if it passed every check and didn't need anyone.
    pub approved_by: Option<String>,
    pub who: String,
    /// The branch, commit and run, if a build sent it.
    pub build: Option<String>,
    pub reference: Option<String>,
    pub deleted: bool,
    /// What it is now, if something has happened since.
    pub since: Option<Status>,
    /// Who has read it since, if nobody had before, or who stopped it.
    pub later: Option<String>,
    /// Who looks after it, if that isn't whoever uploaded it.
    pub owner: Option<String>,
    /// When somebody has to say that it's still needed, if they're asked about it now, and whether that's passed.
    pub due: Option<(When, bool)>,
}
impl Entry {
    /// Where it was in its folder. Its name is already beside this.
    pub fn folder(&self) -> Option<&str> {
        Some(self.path.as_deref()?.rsplit_once('/')?.0)
    }
}
/// When somebody is asked about this file, if it's one of those to ask about now.
fn due_now(file: &SignedFile) -> Option<i64> {
    let usable = !matches!(file.since, Some(Since::Blocked | Since::KeyOff));
    file.care.due.filter(|_| usable && file.care.asked)
}
/// Everyone who approved it, oldest decision first.
fn approvers(file: &SignedFile) -> impl Iterator<Item = &str> {
    approvals(&file.listed).into_iter().map(|(who, _)| who)
}
/// Who approved a file, and when.
pub(crate) fn approvals(listed: &brigalow_store::intake::Listed) -> Vec<(&str, i64)> {
    let decisions = listed.request.iter().flat_map(|r| &r.decisions);
    let counts = decisions.filter(|d| d.counts && d.decision == Decision::Approve);
    counts.map(|d| (d.actor.as_str(), d.at)).collect()
}
impl Entry {
    pub(crate) fn new(file: &SignedFile, people: &People) -> Self {
        let listed = &file.listed;
        let request = listed.request.as_ref();
        let names: Vec<String> = approvers(file).map(|a| people.short(a)).collect();
        Self {
            id: listed.intake.id,
            name: listed.intake.name.clone(),
            path: file.path.clone(),
            source: file.folder.clone(),
            signed: request.and_then(|r| r.closed_at).map(When),
            approved_by: request
                .and_then(|r| r.approval.as_ref())
                .map(|_| names.join(", ")),
            who: people.short(&listed.intake.principal.actor),
            build: crate::builds::in_brief(&listed.intake.principal),
            reference: listed.intake.reference.clone(),
            deleted: listed.deleted_at.is_some(),
            since: file.since.map(|s| match s {
                Since::Blocked => intake::NOW_BLOCKED,
                Since::KeyOff => Status {
                    label: "Key turned off",
                    tone: "bad",
                    busy: false,
                },
                Since::Review => Status {
                    label: "Needs a reviewer",
                    tone: "warn",
                    busy: false,
                },
            }),
            later: file.read_since.as_deref().map(|a| {
                let did = match file.stopped {
                    Some(_) => "stopped it",
                    None => "read it later",
                };
                format!("{} {did}", people.short(a))
            }),
            owner: match &file.care.owner {
                Some(owner) if *owner != listed.intake.principal.actor => {
                    Some(format!("Owner: {}", people.short(owner)))
                }
                _ => None,
            },
            due: due_now(file).map(|at| (When(at), at <= crate::auth::now())),
        }
    }
}
pub(crate) struct Group {
    pub name: &'static str,
    pub label: &'static str,
    pub current: bool,
}
#[derive(Template)]
#[template(path = "register.html")]
pub(crate) struct RegisterTemplate {
    pub shell: Shell,
    /// Whether this is everyone's files, or only the reader's.
    pub all: bool,
    /// Whether they can open Numbers for a period and Who approves whom, for the whole organisation or for a project.
    pub audits: bool,
    pub search: String,
    pub from: String,
    pub to: String,
    pub read: &'static str,
    pub groups: Vec<Group>,
    pub key: Option<Uuid>,
    /// Whether only files with no timestamp are showing.
    pub unstamped: bool,
    /// The file whose code these have.
    pub code: Option<intake::SameCode>,
    /// Whether the person looking is a reviewer.
    pub reviews: bool,
    pub carry: String,
    /// The dates in words, and the search without them.
    pub dates: Option<(String, String)>,
    /// Whose files these are, and the search without that.
    pub owner: String,
    pub any_owner: String,
    /// The same for one person: their key, and their name.
    pub person: Option<(String, String)>,
    /// An administrator is choosing files to hand over, and who could have them.
    pub choosing: bool,
    pub heirs: Vec<crate::owners::Heir>,
    /// The same list, with or without choosing.
    pub other_way: String,
    /// How many were just handed over.
    pub handed: Option<usize>,
    pub total: i64,
    pub entries: Vec<Entry>,
    pub older: Option<Uuid>,
    pub first_page: bool,
    /// When Brigalow last looked at signed files again, and whether that's too long ago.
    pub looked: Option<When>,
    pub overdue: bool,
    /// How many of the files that are now blocked a block list can't name.
    pub left_out: usize,
    /// They looked for a fingerprint that isn't here, and this is when Brigalow moved to an older copy of its database.
    pub moved: Option<When>,
}
/// Whether this is a SHA-256 fingerprint.
pub(crate) fn is_fingerprint(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| b.is_ascii_hexdigit())
}
/// What to search for. A fingerprint gets pasted in groups, with colons, or with the rest of the line from `Get-FileHash`. Then
/// it has to find the same as by itself, because finding nothing looks as if somebody changed the file.
pub(crate) fn searched(text: &str) -> String {
    let text = text.trim();
    if let Some(print) = text.split_whitespace().find(|w| is_fingerprint(w)) {
        return print.into();
    }
    let lower = text.to_ascii_lowercase();
    let rest = ["sha-256", "sha256"]
        .iter()
        .find_map(|l| lower.strip_prefix(l));
    let whole = rest.unwrap_or(&lower).replace([' ', ':', '-', '='], "");
    match is_fingerprint(&whole) {
        true => whole,
        false => text.chars().take(200).collect(),
    }
}
impl RegisterTemplate {
    /// Whether they searched for a fingerprint. Not finding one is easy to read too much into.
    fn fingerprint(&self) -> bool {
        is_fingerprint(&self.search)
    }
    /// Whether anything besides the search does.
    fn narrowed_more(&self) -> bool {
        self.read != "all"
            || self.key.is_some()
            || self.unstamped
            || self.code.is_some()
            || !self.owner.is_empty()
            || self.person.is_some()
            || !self.from.is_empty()
            || !self.to.is_empty()
    }
    /// How many of the choices behind **Filter** are in use.
    fn filters(&self) -> usize {
        usize::from(self.dates.is_some())
            + usize::from(!self.owner.is_empty() || self.person.is_some())
    }
    /// Whether they asked for lines that Brigalow can't look for. The list is empty then, and that mustn't look like good news.
    fn not_looked(&self) -> bool {
        self.code.as_ref().is_some_and(|c| c.refused.is_some())
    }
    /// Whether anything narrows the list down.
    fn narrowed(&self) -> bool {
        self.read != "all" || !self.carry.is_empty()
    }
}
/// Leaves out who stopped a file and why, if this person can't open the one that was said about. Anything that lists signed files
/// goes through this.
async fn only_what_they_may_read(
    state: &AppState,
    p: &Principal,
    files: &mut [SignedFile],
) -> std::result::Result<(), brigalow_store::Error> {
    use crate::again::{can_open, instead, said_about};
    let about = |f: &SignedFile| said_about(f.listed.intake.id, f.copied_from);
    let all: Vec<Uuid> = files.iter().map(about).collect();
    let seen = can_open(state, p, &all).await?;
    for file in files.iter_mut().filter(|f| !seen.contains(&about(f))) {
        file.stopped = file.stopped.take().map(|_| instead(file.copied_from));
        file.read_since = None;
    }
    Ok(())
}
async fn people(
    state: &AppState,
    p: &Principal,
    viewer: &str,
    files: &[SignedFile],
) -> Result<People> {
    people_and(state, p, viewer, files, std::iter::empty()).await
}
/// The same, and these people too.
async fn people_and<'a>(
    state: &AppState,
    p: &Principal,
    viewer: &str,
    files: &'a [SignedFile],
    more: impl Iterator<Item = &'a str>,
) -> Result<People> {
    let mut actors: Vec<&str> = more.collect();
    for file in files {
        actors.extend(intake::involved(&file.listed));
        actors.extend(file.read_since.as_deref());
        actors.extend(file.care.owner.as_deref());
        actors.extend(file.care.answer.as_ref().map(|a| a.by.as_str()));
    }
    let people = People::load(&state.store.acting_for(p), viewer, actors.into_iter()).await?;
    Ok(people.with(crate::people::Services::of(state, p.org_id)))
}
pub async fn page(
    State(state): State<AppState>,
    Path(org): Path<Uuid>,
    Query(query): Query<RegisterQuery>,
    headers: HeaderMap,
) -> Result<Html<String>> {
    let session = reader(&state, org, &headers).await?;
    let p = &session.principal;
    let (find, same) = query.find_code(&state, p, intake::A_LOOK).await?;
    let tenant = state.store.acting_for(p);
    let mut files = tenant.signed(&find, query.after, PAGE + 1).await?;
    let (total, _) = tenant.count_signed(&find).await?;
    let more = files.len() as i64 > PAGE;
    files.truncate(PAGE as usize);
    only_what_they_may_read(&state, p, &mut files).await?;
    let people = people(&state, p, &p.actor, &files).await?;
    let asks = tenant.review_period().await?;
    let asks = asks.is_some_and(|r| r.months.is_some());
    let choosing = query.choose == "true" && p.allows(Action::ManageIdentity);
    let heirs = match choosing {
        true => {
            let senders = files.iter().map(|f| &f.listed.intake);
            let senders = senders.map(|i| (i.project, i.principal.actor.as_str()));
            let senders: Vec<(Uuid, &str)> = senders.collect();
            crate::owners::heirs(org, &tenant.users().await?, &senders)
        }
        false => vec![],
    };
    let link = |query: RegisterQuery| {
        let carry = query.carry();
        let more = if carry.is_empty() { "" } else { "&" };
        let read = Read::EVERY.iter().find(|(r, ..)| *r == query.read);
        format!("read={}{more}{carry}", read.map_or("all", |r| r.1))
    };
    let all = state.store.whole(org, Why::LookingAgain);
    let looked = all.looked_at().await?;
    let read = Read::EVERY.iter().find(|(r, ..)| *r == query.read);
    let page = RegisterTemplate {
        shell: Shell::load(&state, org, &session, "scripts").await?,
        all: p.sees_others(),
        audits: p.allows_somewhere(Action::Audit),
        read: read.map_or("all", |r| r.1),
        groups: query.read.groups(asks),
        owner: query.owner(),
        person: query
            .whose(&state, p)
            .await?
            .map(|u| (query.person().to_string(), u.name)),
        any_owner: link(RegisterQuery {
            owner: String::new(),
            person: String::new(),
            ..query.clone()
        }),
        other_way: link(RegisterQuery {
            choose: if choosing { "" } else { "true" }.into(),
            ..query.clone()
        }),
        choosing,
        heirs,
        handed: query.handed.parse().ok(),
        key: query.key,
        unstamped: find.unstamped,
        code: same,
        reviews: match state.intake.as_ref() {
            Some(service) => crate::again::reviews_any(&state, p, service.projects(org)).await?,
            None => false,
        },
        carry: query.carry(),
        dates: query
            .period
            .says()
            .map(|says| (says, query.carry_with(String::new()))),
        total,
        entries: files
            .iter()
            .map(|f| {
                let mut entry = Entry::new(f, &people);
                // On every row that a build sent, this would only be noise.
                if choosing && f.care.owner.is_none() {
                    entry.owner = Some("No owner".into());
                }
                entry
            })
            .collect(),
        older: files.last().filter(|_| more).map(|f| f.listed.intake.id),
        first_page: query.after.is_none(),
        overdue: match looked {
            None => tenant.signed_since().await?,
            looked => looked,
        }
        .is_some_and(|at| at + 3 * 86_400 < crate::auth::now()),
        looked: looked.map(When),
        left_out: match query.read {
            // The block list is for the whole organisation, and so is what it leaves out.
            Read::Blocked if !p.is_limited() => {
                let all = state.store.whole(org, Why::BlockList);
                let files = all.blocked_files(&find.listed).await?;
                files.len() - crate::again::refused(&files).len()
            }
            _ => 0,
        },
        from: find
            .from
            .map(|_| query.period.from.clone())
            .unwrap_or_default(),
        to: find.to.map(|_| query.period.to.clone()).unwrap_or_default(),
        moved: match find.text.as_deref() {
            Some(text) if total == 0 && is_fingerprint(text) => {
                let log = state.store.whole(org, Why::History);
                log.moved_to_a_copy().await?.map(When)
            }
            _ => None,
        },
        search: find.text.unwrap_or_default(),
    };
    page.render()
        .map(Html)
        .map_err(|_| WebError(StatusCode::INTERNAL_SERVER_ERROR))
}
/// How far back **Who approves whom** looks.
const PAIR_DAYS: i32 = 90;
pub(crate) struct PairRow {
    /// Their name, and how they sign in.
    pub author: (String, String),
    pub reviewer: (String, String),
    pub files: i64,
    /// How many of the reviewer's own files the author approved.
    pub back: i64,
    pub quick: i64,
}
#[derive(Template)]
#[template(path = "pairs.html")]
pub(crate) struct PairsTemplate {
    pub shell: Shell,
    pub days: i32,
    pub rows: Vec<PairRow>,
}
/// Each pair, with how often it goes the other way.
pub(crate) fn pair_rows(pairs: &[brigalow_store::register::Pair], people: &People) -> Vec<PairRow> {
    let back = |author: &str, reviewer: &str| {
        let other =
            |p: &&brigalow_store::register::Pair| p.author == reviewer && p.reviewer == author;
        pairs.iter().find(other).map_or(0, |p| p.files)
    };
    let row = |p: &brigalow_store::register::Pair| PairRow {
        author: people.apart(&p.author),
        reviewer: people.apart(&p.reviewer),
        files: p.files,
        back: back(&p.author, &p.reviewer),
        quick: p.quick,
    };
    pairs.iter().map(row).collect()
}
#[derive(Template)]
#[template(path = "numbers.html")]
pub(crate) struct NumbersTemplate {
    pub shell: Shell,
    pub from: String,
    pub to: String,
    /// The period, for links to lists.
    pub carry: String,
    pub total: i64,
    /// Each way an upload can end: what it's called, how many, what that means, and where to see them.
    pub rows: Vec<(&'static str, i64, &'static str, Option<String>)>,
    pub different: i64,
    pub half: Option<String>,
    pub longest: Option<String>,
    /// Who decided how many: their name, their address and the number.
    pub deciders: Vec<((String, String), i64)>,
    /// How owners keep up, if the organisation has them asked.
    pub care: Option<Care>,
}
/// Whether people say in time that signed files are still needed.
pub(crate) struct Care {
    /// How many were said to be still needed in the period.
    pub answered: i64,
    /// How many are due within two weeks, and how many are overdue. That's now, whatever the period.
    pub soon: i64,
    pub overdue: i64,
}
/// How long something took, for people. The biggest two units are enough.
fn lasted(seconds: i64) -> String {
    let unit = |n: i64, name: &str| match n {
        0 => None,
        1 => Some(format!("1 {name}")),
        n => Some(format!("{n} {name}s")),
    };
    let (days, hours, minutes) = (seconds / 86_400, seconds / 3600 % 24, seconds / 60 % 60);
    let parts = match days {
        0 => [unit(hours, "hour"), unit(minutes, "minute")],
        _ => [unit(days, "day"), unit(hours, "hour")],
    };
    let parts: Vec<String> = parts.into_iter().flatten().collect();
    match parts.is_empty() {
        true => "less than a minute".into(),
        false => parts.join(" "),
    }
}
impl NumbersTemplate {
    pub(crate) fn new(
        shell: Shell,
        period: &Period,
        numbers: &brigalow_store::register::Numbers,
        people: &People,
    ) -> Self {
        let org = shell.org;
        let carry = period.query();
        let signed = |read: &str| {
            let more = if carry.is_empty() { "" } else { "&" };
            Some(format!("/orgs/{org}/signed?read={read}{more}{carry}"))
        };
        // The signed files go by when they were signed, so a list only has the same files without dates.
        let list = |read: &str| signed(read).filter(|_| carry.is_empty());
        let count = |name: &str| numbers.ended.get(name).copied().unwrap_or(0);
        let rows = [
            ("automatic", "Signed by the checks alone", "The checks found nothing risky, so nobody read them. Your organisation chooses which files that goes for", list("no")),
            ("approved", "Signed after a person approved", "The checks found something that a person has to judge, and a reviewer who didn\u{2019}t upload it said yes", list("yes")),
            ("rejected", "Rejected by a person", "A reviewer said no, and why. A corrected one counts again, as a new upload", None),
            ("blocked", "Blocked by the checks", "Something that Brigalow never signs, such as malware or a hidden command. Nobody can override that. It can be an old habit in a harmless script, so a high number doesn\u{2019}t prove an attack", None),
            ("withdrawn", "Taken back", "Whoever uploaded it changed their mind before it was signed", None),
            ("expired", "Not decided in time", "No reviewer answered before the request closed. More than a few means that there aren\u{2019}t enough reviewers", None),
            ("failed", "Couldn\u{2019}t finish", "Something else stopped it, such as a service that was away or a key that was turned off. The file may be fine", None),
            ("waiting", "Waiting for a person now", "Nobody has decided yet", Some(format!("/orgs/{org}/scripts?show=review"))),
            ("busy", "Being checked or signed now", "Look again in a few minutes", Some(format!("/orgs/{org}/scripts?show=busy"))),
        ];
        let rows = rows.map(|(name, label, means, link)| {
            let n = count(name);
            (label, n, means, link.filter(|_| n > 0))
        });
        let who = |(actor, n): &(String, i64)| (people.apart(actor), *n);
        Self {
            shell,
            from: period.from.clone(),
            to: period.to.clone(),
            carry,
            total: numbers.ended.values().sum(),
            rows: rows.to_vec(),
            different: numbers.different,
            half: numbers.half.map(lasted),
            longest: numbers.longest.map(lasted),
            deciders: numbers.deciders.iter().map(who).collect(),
            care: None,
        }
    }
}
/// What became of everything that was uploaded in a period, for whoever has to explain it.
pub async fn numbers(
    State(state): State<AppState>,
    Path(org): Path<Uuid>,
    Query(period): Query<Period>,
    headers: HeaderMap,
) -> Result<Html<String>> {
    let session = reader(&state, org, &headers).await?;
    let p = &session.principal;
    if !p.allows_somewhere(Action::Audit) {
        return Err(WebError(StatusCode::FORBIDDEN));
    }
    let tenant = state.store.acting_for(p).only_where(p, Action::Audit);
    let numbers = tenant.numbers(period.from(), period.to()).await?;
    let actors = numbers.deciders.iter().map(|(actor, _)| actor.as_str());
    // As for who approves whom, nobody is "you" here.
    let people = People::load(&tenant, "", actors).await?;
    let shell = Shell::load(&state, org, &session, "scripts").await?;
    let mut page = NumbersTemplate::new(shell, &period, &numbers, &people);
    let answered = tenant.answers(period.from(), period.to()).await?;
    let asks = tenant.review_period().await?;
    // What was said before it was turned off still counts.
    if answered > 0 || asks.is_some_and(|r| r.months.is_some()) {
        let listed = crate::again::listed(&state, org).await?;
        let counts = tenant
            .due_counts(brigalow_store::owners::Whose::Everyone, &listed)
            .await?;
        page.care = Some(Care {
            answered,
            soon: counts.soon,
            overdue: counts.overdue,
        });
    }
    let page = page.render().map(Html);
    page.map_err(|_| WebError(StatusCode::INTERNAL_SERVER_ERROR))
}
/// Who approves whom, for the people who watch over that. It's numbers only: Brigalow can't know what anybody read, and in a
/// small team it's normal for two people to approve each other's work.
pub async fn pairs(
    State(state): State<AppState>,
    Path(org): Path<Uuid>,
    headers: HeaderMap,
) -> Result<Html<String>> {
    let session = reader(&state, org, &headers).await?;
    let p = &session.principal;
    if !p.allows_somewhere(Action::Audit) {
        return Err(WebError(StatusCode::FORBIDDEN));
    }
    let tenant = state.store.acting_for(p).only_where(p, Action::Audit);
    let pairs = tenant.pairs(PAIR_DAYS).await?;
    let actors = pairs
        .iter()
        .flat_map(|p| [p.author.as_str(), p.reviewer.as_str()]);
    // Nobody is "you" here, so that it reads the same for whoever looks at it.
    let people = People::load(&tenant, "", actors).await?;
    let page = PairsTemplate {
        shell: Shell::load(&state, org, &session, "scripts").await?,
        days: PAIR_DAYS,
        rows: pair_rows(&pairs, &people),
    };
    let page = page.render().map(Html);
    page.map_err(|_| WebError(StatusCode::INTERNAL_SERVER_ERROR))
}
async fn reader(
    state: &AppState,
    org: Uuid,
    headers: &HeaderMap,
) -> Result<brigalow_store::identity::Credential> {
    if !intake::enabled(state, org) {
        return Err(WebError(StatusCode::NOT_FOUND));
    }
    let session = web::session(state, headers, org).await?;
    if !session.principal.has_a_role() {
        return Err(WebError(StatusCode::FORBIDDEN));
    }
    Ok(session)
}
const HEADINGS: &str = "\u{feff}\"File\",\"Where it was in its folder\",\"Signed (UTC)\",\"Approved by\",\"Uploaded by\",\"Uploaded (UTC)\",\"Ticket or change number\",\"Where it came from\",\"What the checks found\",\"Now\",\"Found since\",\"Last checked again (UTC)\",\"Read since by\",\"Stopped by\",\"SHA-256 of the original\",\"Key\",\"Link\",\"Folder or build\",\"SHA-256 of the signed copy\",\"A newer file with this name was signed (UTC)\",\"Policy\",\"Approvals needed\",\"What was signed without a person then\",\"Downloaded by\",\"Approvers who got or lost the role within a week\",\"Checked by\"";
/// Who looks after each file, and what they said about it. These come last, so that nothing that reads the older columns by their
/// place has to change.
const OWNER_HEADINGS: &str =
    "\"Owner\",\"Look at it again by (UTC)\",\"Last answer\",\"Answered by\",\"Answered (UTC)\"";
/// Names for one cell. Excel cuts off what's past 32,767 characters without a word, so a longer list says that it goes on.
fn everybody(names: Vec<String>) -> String {
    const MOST: usize = 30_000;
    let (mut out, mut left) = (String::new(), names.len());
    for name in names {
        if out.chars().count() + name.chars().count() > MOST {
            return format!("{out}; and {left} more, who are on the file's page");
        }
        if !out.is_empty() {
            out += "; ";
        }
        out += &name;
        left -= 1;
    }
    out
}
/// What a spreadsheet only has for people who can see everybody's files.
struct ForStaff<'a> {
    /// Each time the rules changed, and what they were from then on.
    rules: &'a [(i64, serde_json::Value)],
    /// Who has downloaded this file.
    had: Option<&'a Vec<String>>,
    /// Each time somebody's access changed.
    changes: &'a [brigalow_store::access::RoleChange],
}
/// One file for a spreadsheet. It names people in full, because whoever reads it may not know them.
fn row(
    file: &SignedFile,
    versions: Option<&Versions>,
    copies: Option<&Vec<String>>,
    people: &People,
    // For the people who can see everybody's files. The others only need to know how their own went.
    staff: Option<ForStaff>,
    org: Uuid,
    site: &str,
) -> String {
    let intake = &file.listed.intake;
    let request = file.listed.request.as_ref();
    let rules = staff.as_ref().map(|s| s.rules);
    let at = |t: Option<i64>| t.map(|t| When(t).plain()).unwrap_or_default();
    let approved: Vec<String> = approvers(file).map(|a| people.full(a)).collect();
    let found = intake.verdict.iter().flat_map(|v| v.found());
    let found: Vec<String> = found
        .map(|f| crate::intake::visible_line(&f.detail))
        .collect();
    let since = file.later.iter().flat_map(|l| &l.reasons);
    let mut since: Vec<String> = since
        .map(|r| crate::intake::visible_line(&r.detail))
        .collect();
    since.extend(file.stopped.clone());
    if file.since == Some(Since::Blocked) && since.is_empty() {
        since.push("It\u{2019}s on a threat list".into());
    }
    if file.since == Some(Since::KeyOff) {
        since.insert(
            0,
            "The key that signed it has been turned off. Ask your IT security team before you use it".into(),
        );
    }
    // Stopping a file doesn't mean they read it.
    let by = |so: bool| {
        let who = file.read_since.as_deref().filter(|_| so);
        who.map(|a| people.full(a)).unwrap_or_default()
    };
    let cells = [
        intake.name.clone(),
        file.path.clone().unwrap_or_default(),
        at(request.and_then(|r| r.closed_at)),
        match request.and_then(|r| r.approval.as_ref()) {
            Some(_) => approved.join("; "),
            None => "Automatic checks only. Nobody read it first".into(),
        },
        people.full(&intake.principal.actor),
        at(Some(file.listed.created_at)),
        intake.reference.clone().unwrap_or_default(),
        intake.origin.clone().unwrap_or_default(),
        found.join("; "),
        match file.since {
            Some(Since::Blocked) => "Now blocked",
            Some(Since::KeyOff) => "Key turned off",
            Some(Since::Review) => "Needs a reviewer",
            None => "",
        }
        .into(),
        since.join("; "),
        match file.again {
            Some(look) if look.finished => at(Some(look.at)),
            Some(look) => format!("Didn\u{2019}t finish {}", When(look.at).plain()),
            None => String::new(),
        },
        by(file.stopped.is_none()),
        by(file.stopped.is_some()),
        intake.sha256.clone(),
        file.key.map(|k| k.to_string()).unwrap_or_default(),
        format!("{site}/orgs/{org}/scripts/{}", intake.id),
        file.folder
            .as_ref()
            .map(|f| f.1.clone())
            .unwrap_or_default(),
        // Nothing until somebody downloads it. Until then, there are no copies.
        copies.map(|c| c.join("; ")).unwrap_or_default(),
        at(versions.and_then(|v| v.newest).map(|(_, at)| at)),
        rules
            .and(request.and_then(|r| r.policy.clone()))
            .unwrap_or_default(),
        rules
            .map(|_| request.and_then(|r| r.approval.as_ref()))
            .map(|a| crate::settings::approvals_needed(a, people))
            .unwrap_or_default(),
        rules
            .zip(file.listed.checked_at)
            .map(|(all, at)| crate::settings::without_a_person(all, intake.project, at))
            .map(|said| said.unwrap_or("Not known"))
            .unwrap_or_default()
            .into(),
        staff
            .as_ref()
            .and_then(|s| s.had)
            .map(|had| everybody(had.iter().map(|a| people.full(a)).collect()))
            .unwrap_or_default(),
        staff
            .as_ref()
            .map(|s| {
                crate::settings::short_lived(
                    file.listed.intake.project,
                    s.changes,
                    &approvals(&file.listed),
                    people,
                )
            })
            .unwrap_or_default()
            .join(". "),
        crate::intake::checked_by(intake.checked_by.as_ref()),
    ];
    let build = crate::builds::cells(&intake.principal);
    let usable = !matches!(file.since, Some(Since::Blocked | Since::KeyOff));
    let current = versions.is_none_or(Versions::current);
    let answer = file.care.answer.as_ref();
    let care = [
        match &file.care.owner {
            Some(owner) => people.full(owner),
            None => "No owner".into(),
        },
        at(file.care.due.filter(|_| usable && current)),
        answer
            .map(|a| format!("Still needed: {}", a.reason))
            .unwrap_or_default(),
        answer.map(|a| people.full(&a.by)).unwrap_or_default(),
        at(answer.map(|a| a.at)),
    ];
    let cells = cells.iter().chain(&build).chain(&care).map(|c| cell(c));
    let mut line = cells.collect::<Vec<_>>().join(",");
    line += "\r\n";
    line
}
/// Everything the search finds, for a spreadsheet. It's sent a part at a time, however long it is.
pub async fn export(
    State(state): State<AppState>,
    Path(org): Path<Uuid>,
    Query(query): Query<RegisterQuery>,
    headers: HeaderMap,
) -> Result<Response> {
    let session = reader(&state, org, &headers).await?;
    let p = session.principal;
    let (find, same) = query.find_code(&state, &p, intake::A_LONG_LOOK).await?;
    // A spreadsheet can't say that some are missing, and somebody may be counting on it.
    match same {
        Some(s) if s.refused.is_some() => return Err(WebError(StatusCode::BAD_REQUEST)),
        Some(s) if s.cut => return Err(WebError(StatusCode::SERVICE_UNAVAILABLE)),
        _ => {}
    }
    let site = web::site(&state)?.to_string();
    state
        .store
        .acting_for(&p)
        .record(
            &p.actor,
            "script.register_exported",
            &org.to_string(),
            Value::Null,
        )
        .await?;
    let marking = state.portal.marking;
    let headings = format!(
        "{HEADINGS},{},{OWNER_HEADINGS}\r\n",
        crate::builds::HEADINGS
    );
    let headings = crate::marking::rows(headings, marking, true);
    let first =
        futures_util::stream::once(async { Ok::<_, std::io::Error>(Bytes::from(headings)) });
    // These read the whole log. Only what's about a file in the list goes into its row.
    let log = state.store.whole(org, Why::Downloads);
    let (copies, rules) = (log.signed_copies().await?, log.rules().await?);
    // Whoever only sees their own files doesn't see who has them.
    let (had, changes) = match p.sees_others() {
        true => (
            log.everyone_who_downloaded().await?,
            crate::settings::role_changes(&log, org).await?,
        ),
        false => Default::default(),
    };
    let known = std::sync::Arc::new((rules, had, changes));
    let (made_by, viewer) = (state.clone(), p.actor.clone());
    let start = (None, state, p, find, site, copies, known);
    let rest = futures_util::stream::try_unfold(
        start,
        move |(after, state, p, find, site, copies, known)| async move {
            let failed = || std::io::Error::other("the register is unavailable");
            let tenant = state.store.acting_for(&p);
            let mut files = tenant
                .signed(&find, after, 500)
                .await
                .map_err(|_| failed())?;
            let left_out = only_what_they_may_read(&state, &p, &mut files).await;
            left_out.map_err(|_| failed())?;
            let Some(last) = files.last().map(|f| f.listed.intake.id) else {
                return Ok(None);
            };
            // Nobody is "You" in a file that gets passed on.
            let had = |f: &SignedFile| known.1.get(&f.listed.intake.id);
            let who = files.iter().filter_map(had).flatten().map(String::as_str);
            let who = who.chain(
                known
                    .2
                    .iter()
                    .flat_map(|c| [c.actor.as_str(), c.by.as_str()]),
            );
            let people = people_and(&state, &p, "", &files, who).await;
            let people = people.map_err(|_| failed())?;
            let ids: Vec<Uuid> = files.iter().map(|f| f.listed.intake.id).collect();
            let versions = tenant
                .versions(&ids, find.submitter.as_deref(), &find.listed)
                .await
                .map_err(|_| failed())?;
            let row = |f: &SignedFile| {
                let versions = versions.get(&f.listed.intake.id);
                let copies = copies.get(&f.listed.intake.id);
                let staff = p.sees_all_in(f.listed.intake.project).then(|| ForStaff {
                    rules: &known.0,
                    had: had(f),
                    changes: &known.2,
                });
                row(f, versions, copies, &people, staff, org, &site)
            };
            let text: String = files.iter().map(row).collect();
            let text = crate::marking::rows(text, marking, false);
            Ok(Some((
                Bytes::from(text),
                (Some(last), state, p, find, site, copies, known),
            )))
        },
    );
    let all = futures_util::StreamExt::chain(first, rest);
    let made = crate::log::sealed(all, (made_by, org), viewer, "brigalow-signed-files.csv");
    let body = Body::from_stream(made);
    let name = "attachment; filename=\"brigalow-signed-files.csv\"";
    let headers = [
        (header::CONTENT_TYPE, "text/csv; charset=utf-8"),
        (header::CONTENT_DISPOSITION, name),
    ];
    Ok((headers, body).into_response())
}
#[cfg(test)]
pub(crate) fn sample(shell: Shell, entries: Vec<Entry>, read: &'static str) -> RegisterTemplate {
    let chosen = Read::EVERY.iter().find(|(_, name, _)| *name == read);
    let chosen = chosen.map_or(Read::All, |(r, ..)| *r);
    let audits = shell.can_audit;
    RegisterTemplate {
        shell,
        all: true,
        audits,
        search: String::new(),
        from: String::new(),
        to: String::new(),
        read,
        groups: chosen.groups(true),
        owner: String::new(),
        any_owner: format!("read={read}"),
        person: None,
        choosing: false,
        heirs: vec![],
        other_way: format!("read={read}&choose=true"),
        handed: None,
        key: None,
        unstamped: false,
        code: None,
        reviews: true,
        carry: String::new(),
        dates: None,
        total: 312,
        entries,
        older: Some(Uuid::from_u128(9)),
        first_page: true,
        looked: Some(When(1_797_990_000)),
        overdue: false,
        left_out: 0,
        moved: None,
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn taking_the_dates_off_keeps_the_rest_of_the_search() {
        let (key, code) = (Uuid::from_u128(1), Uuid::from_u128(2));
        let query = RegisterQuery {
            read: Read::default(),
            q: " Sam & co ".into(),
            key: Some(key),
            timestamp: Some(Timestamp::No),
            code: Some(code),
            lines: "3, 12-14".into(),
            owner: " me ".into(),
            person: "left out, because an owner was typed".into(),
            choose: String::new(),
            handed: "3".into(),
            after: Some(Uuid::from_u128(3)),
            period: serde_json::from_str(r#"{"from":"2026-12-01","to":"2026-12-31"}"#).unwrap(),
        };
        let rest =
            format!("q=Sam+%26+co&key={key}&timestamp=no&code={code}&lines=3%2C+12-14&owner=me");
        assert_eq!(query.carry_with(String::new()), rest);
        let all = query.carry();
        assert!(all.starts_with("from=2026-12-01&from_at=") && all.ends_with(&rest));
    }
    #[test]
    fn at_aud_06_a_fingerprint_is_found_however_it_was_pasted() {
        let print = "8b65da40321a9dc1ce0961924c5e74d5067eefba5737c34bb5e531151c1aae72";
        let groups = |n: usize, by: &str| {
            let parts: Vec<_> = (0..64).step_by(n).map(|i| &print[i..i + n]).collect();
            parts.join(by)
        };
        for pasted in [
            print.to_string(),
            print.to_uppercase(),
            groups(2, ":"),
            groups(2, "-").to_uppercase(),
            groups(8, " "),
            format!("SHA256 {print}"),
            format!("SHA-256: {}", groups(4, " ")),
            format!("SHA256          {print}       C:\\Audit\\brigalow-signed-files.csv"),
        ] {
            assert_eq!(searched(&pasted).to_lowercase(), print, "{pasted}");
        }
        // Anything else is what they typed.
        for other in ["CHG-2041", "Get-Sha256: all", &print[..60], "sam riley"] {
            assert_eq!(searched(&format!(" {other} ")), other);
        }
        assert_eq!(searched(&"\u{e9}".repeat(300)).chars().count(), 200);
    }
    #[test]
    fn at_aud_06_a_list_too_long_for_excel_says_that_it_goes_on() {
        let names = |n: usize| (0..n).map(|i| format!("Person {i} (person.{i}@example.test)"));
        let short = everybody(names(40).collect());
        assert!(short.ends_with("(person.39@example.test)") && !short.contains("more"));
        let long = everybody(names(2_000).collect());
        assert!(long.chars().count() < 32_767 && long.contains(" more, who are on"));
        let listed = long.matches("; Person").count() + 1;
        assert!(long.ends_with(&format!(
            "and {} more, who are on the file's page",
            2_000 - listed
        )));
    }
}
