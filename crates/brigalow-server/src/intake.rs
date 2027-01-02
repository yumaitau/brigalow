//! Opt-in script portal: upload, scan, detonate, decide, sign, download.
//! The browser never supplies a digest here; Brigalow derives it from the scanned bytes.
use crate::{
    again::News,
    changes::{Before, Changes, Found, TurnedDown},
    outcome::{self, Mark, Outcome, Step, Value, When},
    people::People,
    scanner::Scanner,
    web::{self, Result, WebError},
    AppState,
};
use askama::Template;
use axum::{
    body::Body,
    extract::{Multipart, Path, Query, State},
    http::{header, HeaderMap, StatusCode},
    response::{Html, IntoResponse, Redirect, Response},
    Json,
};
use brigalow_core::{
    intake::{self, Intake, Kind, Route, Verdict, WithoutReview, MAX_PROGRAM_BYTES},
    keys::{KeyRecord, KeyState},
    macros::summary,
    policy::{Format, Policy, RequestState, Submission},
    rbac::{Action, Principal, Scope},
    similar::{self, Code},
    Purpose,
};
use brigalow_crypto::{artifact, office, program};
use brigalow_store::{
    again::Which,
    folders::{Place, Source},
    intake::{display_state, Group, Listed},
    within, Why, PATIENCE,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    borrow::Cow,
    collections::{HashMap, HashSet},
    sync::{Arc, Mutex},
};
use tokio::sync::Semaphore;
use uuid::Uuid;

const MAX_FILES: usize = 20;
/// Everything in one upload. It's held in memory while the form is read.
const MAX_UPLOAD_BYTES: usize = 100 * 1_048_576;
/// How much source one page shows. Longer scripts are split into pages, never cut short.
const PAGE_LINES: usize = 5000;
pub(crate) const LONGEST_LINE: usize = 5000;
pub const UPLOAD: &str = "/v1/orgs/{org}/projects/{id}/scripts";
pub const STATUS: &str = "/v1/orgs/{org}/scripts/{id}";
pub const KNOWN: &str = "/v1/orgs/{org}/projects/{id}/scripts/known";
pub const SIGNED: &str = "/v1/orgs/{org}/scripts/{id}/signed";
pub const ATTESTATION: &str = "/v1/orgs/{org}/scripts/{id}/attestation";

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    pub org: Uuid,
    pub project: Uuid,
    /// Policy name. Signs scripts with nothing worse than low-severity findings.
    pub auto_policy: String,
    /// Policy name. Must require approval; used when a person needs to look first.
    pub review_policy: String,
    /// Another policy for Office files with macros. Must require approval. They use the review policy without it.
    #[serde(default)]
    pub macro_policy: Option<String>,
    /// The same for programs and installers.
    #[serde(default)]
    pub program_policy: Option<String>,
    /// Whether Office files with macros can be uploaded here. A person always approves them.
    #[serde(default)]
    pub macros: bool,
    /// Whether programs and installers can be uploaded here. A person always approves them too.
    #[serde(default)]
    pub programs: bool,
    /// Which scripts can be signed without a person reading them.
    #[serde(default)]
    pub without_review: WithoutReview,
}
impl Binding {
    /// The policy for a file of this kind that a person has to approve.
    fn reviewed_under(&self, kind: Kind) -> &str {
        let own = match kind {
            Kind::Script => None,
            Kind::Macros => self.macro_policy.as_deref(),
            Kind::Program => self.program_policy.as_deref(),
        };
        own.unwrap_or(&self.review_policy)
    }
    /// Every policy it names, also for files it doesn't take at the moment.
    fn named(&self) -> impl Iterator<Item = &str> {
        let own = [&self.macro_policy, &self.program_policy];
        [self.auto_policy.as_str(), self.review_policy.as_str()]
            .into_iter()
            .chain(own.into_iter().flatten().map(String::as_str))
    }
    fn takes(&self) -> Takes {
        Takes {
            macros: self.macros,
            programs: self.programs,
            without_review: self.without_review,
        }
    }
    /// The ones that files of this kind can need, or all of them.
    fn needs(&self, kind: Option<Kind>) -> impl Iterator<Item = (&str, Uses)> {
        let wanted = move |(name, uses): &(&str, Uses)| match uses.automatic {
            true => {
                self.without_review != WithoutReview::Nothing
                    && kind.is_none_or(|k| k == Kind::Script)
            }
            false => kind.is_none_or(|k| self.reviewed_under(k) == *name),
        };
        self.uses().into_iter().filter(wanted)
    }
    /// The policies that new uploads use, each of them once, and what for.
    fn uses(&self) -> Vec<(&str, Uses)> {
        let mut all = vec![(self.auto_policy.as_str(), Uses::AUTOMATIC)];
        for kind in [Kind::Script, Kind::Macros, Kind::Program] {
            if !self.takes().kind(kind) {
                continue;
            }
            let name = self.reviewed_under(kind);
            let at = all.iter().position(|(n, _)| *n == name);
            let at = at.unwrap_or_else(|| {
                all.push((name, Uses::default()));
                all.len() - 1
            });
            let own = name != self.review_policy;
            match kind {
                Kind::Macros if own => all[at].1.macros = true,
                Kind::Program if own => all[at].1.programs = true,
                _ => all[at].1.reviewed = true,
            }
        }
        all
    }
}
/// What uploads use a policy for.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Uses {
    /// Files that the checks sign by themselves.
    pub automatic: bool,
    /// Files that a person has to approve, if their kind has no policy of its own.
    pub reviewed: bool,
    /// It's only for these, or for one of them.
    pub macros: bool,
    pub programs: bool,
}
impl Uses {
    pub(crate) const AUTOMATIC: Self = Self {
        automatic: true,
        reviewed: false,
        macros: false,
        programs: false,
    };
    #[cfg(test)]
    pub(crate) const REVIEWED: Self = Self {
        automatic: false,
        reviewed: true,
        ..Self::AUTOMATIC
    };
    /// Whether it has to have approvers.
    pub(crate) fn by_a_person(self) -> bool {
        self.reviewed || self.macros || self.programs
    }
}
/// A project, the name of a policy that uploads there use, and what for.
pub(crate) type InUse = (Uuid, String, Uses);
/// What can be uploaded, besides scripts, and what can be signed without a person.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Takes {
    pub macros: bool,
    pub programs: bool,
    pub without_review: WithoutReview,
}
impl Takes {
    /// Whether a person reads every script.
    pub(crate) fn reads_all(self) -> bool {
        self.without_review == WithoutReview::Nothing
    }
    /// Whether everyday Windows reports can be signed without a person.
    pub(crate) fn reports(self) -> bool {
        self.without_review == WithoutReview::Reports
    }
    pub(crate) fn kind(self, kind: Kind) -> bool {
        match kind {
            Kind::Script => true,
            Kind::Macros => self.macros,
            Kind::Program => self.programs,
        }
    }
}
/// How many files are checked at once, unless the settings say otherwise.
pub const CHECKS_AT_ONCE: u32 = 3;
/// How much can be in memory at once, however many files that is. Each check holds a few copies.
const CONTENTS_AT_ONCE: usize = 3 * intake::MAX_SCRIPT_BYTES;
/// How many places a file takes up. Most take one. With more places, a big file takes several.
fn places(kind: Kind, size: usize, all: u32) -> u32 {
    if kind == Kind::Program {
        // Up to 50 MB, so it has the whole server to itself.
        return all;
    }
    let one = CONTENTS_AT_ONCE / all as usize;
    u32::try_from(size.div_ceil(one)).map_or(all, |n| n.clamp(1, all))
}
/// How many places files from folders can use, so one person's folder never holds up everyone else.
fn for_folders(all: u32) -> u32 {
    (all * 2 / 3).max(1)
}
/// Who opened each file, and when, the last one last.
pub type Opened = HashMap<Uuid, Vec<(String, i64)>>;
#[derive(Clone)]
pub struct Service {
    pub bindings: Arc<Vec<Binding>>,
    pub scanner: Arc<Scanner>,
    pub slots: Arc<Semaphore>,
    pub checks_at_once: u32,
    /// How much one person or build can send in 24 hours.
    pub gb_a_day: u32,
    /// Files from folders need one of these before they can wait for a slot.
    pub folder_slots: Arc<Semaphore>,
    /// A program needs this before it can wait for a slot. It takes every slot, so several in the queue would keep an
    /// urgent script behind all of them.
    pub program_turn: Arc<Semaphore>,
    /// Scripts being tried on Windows, which takes minutes, and how many more can wait for a turn.
    pub windows: Arc<Semaphore>,
    pub windows_line: Arc<Semaphore>,
    /// Downloads of a folder's signed copies. Each one keeps the database busy for a while.
    pub zips: Arc<Semaphore>,
    /// Uploads being read. Each can hold 100 MB, so the rest wait their turn.
    pub uploads: Arc<Semaphore>,
    /// Files being checked or waiting for a slot.
    pub working: Arc<Mutex<HashSet<Uuid>>>,
    /// Signed files that a reviewer wants read again now, and when that last failed. If the server stops, the daily look gets
    /// to them anyway.
    pub asked: Arc<Mutex<HashMap<(Uuid, Uuid), Asked>>>,
    /// Who has a waiting file open, and since when, so two reviewers don't read the same one by accident. It decides nothing, and
    /// a restart may forget it.
    pub opened: Arc<Mutex<Opened>>,
}
/// How long somebody is taken to be reading a file they've opened.
const READING_IT: i64 = 30 * 60;
/// How it's going with a file that a reviewer wants read again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Asked {
    Waiting,
    Failed(i64),
    /// It was read again, by a sandbox that's too old to say more.
    OldSandbox,
}
/// How many scripts to try on Windows at a time, and how many in all can be waiting or running. A folder can have
/// thousands, and a person can decide without this.
const WINDOWS_AT_ONCE: usize = 3;
const WINDOWS_LINE: usize = 6;
/// The biggest script to try there. Each one is in memory the whole time, and few that people write are near this.
const WINDOWS_BYTES: usize = 5 * 1_048_576;
/// A place to be checked in, and in whichever line had to be joined first.
struct Turn {
    _slot: tokio::sync::OwnedSemaphorePermit,
    _line: Option<tokio::sync::OwnedSemaphorePermit>,
}
/// Takes a file off the list when its checks end, however they end.
struct Working(Service, Uuid);
impl Drop for Working {
    fn drop(&mut self) {
        self.0.list().remove(&self.1);
    }
}
impl Service {
    pub fn new(
        bindings: Vec<Binding>,
        scanner: Scanner,
        checks_at_once: u32,
        gb_a_day: u32,
    ) -> std::result::Result<Self, &'static str> {
        if !(1..=20).contains(&checks_at_once) {
            return Err("checks_at_once must be from 1 to 20");
        }
        if !(1..=1000).contains(&gb_a_day) {
            return Err("gb_a_day must be from 1 to 1000");
        }
        let mut seen = std::collections::BTreeSet::new();
        if bindings.is_empty()
            || bindings.iter().any(|b| {
                b.org.is_nil()
                    || b.project.is_nil()
                    || b.auto_policy.is_empty()
                    || b.review_policy.is_empty()
                    || b.auto_policy == b.review_policy
                    || !seen.insert((b.org, b.project))
            })
        {
            return Err("invalid script intake bindings");
        }
        for b in &bindings {
            for (name, wrong) in [
                (
                    &b.macro_policy,
                    "macro_policy must have a name, and not the one in auto_policy",
                ),
                (
                    &b.program_policy,
                    "program_policy must have a name, and not the one in auto_policy",
                ),
            ] {
                if name
                    .as_ref()
                    .is_some_and(|n| n.is_empty() || *n == b.auto_policy)
                {
                    return Err(wrong);
                }
            }
            if b.macro_policy.is_some() && !b.macros || b.program_policy.is_some() && !b.programs {
                tracing::warn!(project = %b.project, "there's a policy for a kind of file that this project doesn't take; turn on macros or programs, or take out macro_policy or program_policy");
            }
        }
        Ok(Self {
            bindings: Arc::new(bindings),
            scanner: Arc::new(scanner),
            slots: Arc::new(Semaphore::new(checks_at_once as usize)),
            checks_at_once,
            gb_a_day,
            windows: Arc::new(Semaphore::new(WINDOWS_AT_ONCE)),
            windows_line: Arc::new(Semaphore::new(WINDOWS_LINE)),
            folder_slots: Arc::new(Semaphore::new(for_folders(checks_at_once) as usize)),
            program_turn: Arc::new(Semaphore::new(1)),
            zips: Arc::new(Semaphore::new(2)),
            uploads: Arc::new(Semaphore::new(2)),
            working: Default::default(),
            asked: Default::default(),
            opened: Default::default(),
        })
    }
    fn list(&self) -> std::sync::MutexGuard<'_, HashSet<Uuid>> {
        self.working.lock().unwrap_or_else(|e| e.into_inner())
    }
    /// A reviewer has opened a file that waits for them. Says who else has, and hasn't decided, the last one first.
    pub(crate) fn opens(&self, id: Uuid, actor: &str, now: i64) -> Option<(String, i64)> {
        let mut opened = self.opened.lock().unwrap_or_else(|e| e.into_inner());
        opened.retain(|_, by| {
            by.retain(|(_, at)| at + READING_IT > now);
            !by.is_empty()
        });
        let by = opened.entry(id).or_default();
        by.retain(|(who, _)| who != actor);
        let other = by.last().cloned();
        by.push((actor.into(), now));
        other
    }
    /// Who else has it open, the last one first.
    pub(crate) fn others_read(&self, id: Uuid, actor: &str, now: i64) -> Option<String> {
        let opened = self.opened.lock().unwrap_or_else(|e| e.into_inner());
        let mut by = opened.get(&id)?.iter().rev();
        let other = by.find(|(who, at)| who != actor && at + READING_IT > now);
        other.map(|(who, _)| who.clone())
    }
    /// Which files reviewers want read again, and how that's going.
    pub(crate) fn asked(&self) -> std::sync::MutexGuard<'_, HashMap<(Uuid, Uuid), Asked>> {
        self.asked.lock().unwrap_or_else(|e| e.into_inner())
    }
    /// The ones that are still waiting for that.
    pub(crate) fn still_asked(&self, org: Uuid) -> Vec<Uuid> {
        let asked = self.asked();
        let waiting = asked
            .iter()
            .filter(|((of, _), how)| *of == org && **how == Asked::Waiting);
        waiting.map(|((_, id), _)| *id).collect()
    }
    fn start(&self, id: Uuid) -> Working {
        self.list().insert(id);
        Working(self.clone(), id)
    }
    /// What this server still has in hand. Anything else that never finished was lost in a restart.
    pub fn working(&self) -> Vec<Uuid> {
        self.list().iter().copied().collect()
    }
    /// Waits for a file's turn to be checked. It lasts until this is dropped.
    async fn turn(&self, kind: Kind, places: u32, folder: bool) -> Option<Turn> {
        let line = match (kind, folder) {
            (Kind::Program, _) => Some(self.program_turn.clone().acquire_owned().await.ok()?),
            (_, true) => {
                let most = for_folders(self.checks_at_once);
                let turn = self.folder_slots.clone();
                Some(turn.acquire_many_owned(places.min(most)).await.ok()?)
            }
            _ => None,
        };
        let slot = self.slots.clone().acquire_many_owned(places).await.ok()?;
        Some(Turn {
            _slot: slot,
            _line: line,
        })
    }
    /// Room for work nobody is waiting for, if there's any right now. It never joins the queue, where it would hold up
    /// people's uploads.
    pub(crate) fn spare(&self, size: usize) -> Option<[tokio::sync::OwnedSemaphorePermit; 2]> {
        let places = places(Kind::Script, size, self.checks_at_once);
        // As for a folder, this can't take the last places, which are kept for one person with one file.
        let most = for_folders(self.checks_at_once);
        let turn = self.folder_slots.clone();
        let turn = turn.try_acquire_many_owned(places.min(most)).ok()?;
        let slot = self.slots.clone().try_acquire_many_owned(places).ok()?;
        Some([turn, slot])
    }
    pub(crate) fn projects(&self, org: Uuid) -> Vec<Uuid> {
        let mine = self.bindings.iter().filter(|b| b.org == org);
        mine.map(|b| b.project).collect()
    }
    pub(crate) fn review_policy(&self, org: Uuid, project: Uuid, kind: Kind) -> Option<&str> {
        self.binding(org, project).map(|b| b.reviewed_under(kind))
    }
    pub(crate) fn bindings(&self) -> impl Iterator<Item = &Binding> {
        self.bindings.iter()
    }
    fn binding(&self, org: Uuid, project: Uuid) -> Option<&Binding> {
        self.bindings
            .iter()
            .find(|b| b.org == org && b.project == project)
    }
}
fn service(state: &AppState) -> Result<&Service> {
    state.intake.as_ref().ok_or(WebError(StatusCode::NOT_FOUND))
}
pub fn enabled(state: &AppState, org: Uuid) -> bool {
    state
        .intake
        .as_ref()
        .is_some_and(|s| s.bindings.iter().any(|b| b.org == org))
}
/// What any project here takes, besides scripts.
pub(crate) fn takes(state: &AppState, org: Uuid) -> Takes {
    takes_where(state, org, |_| true)
}
/// The same, for the projects that this person has a role in.
pub(crate) fn takes_for(state: &AppState, p: &Principal) -> Takes {
    takes_where(state, p.org_id, |project| {
        p.allows_in(Action::Read, project)
    })
}
fn takes_where(state: &AppState, org: Uuid, theirs: impl Fn(Uuid) -> bool) -> Takes {
    let bindings = state.intake.iter().flat_map(|s| s.bindings.iter());
    let mine = bindings.filter(|b| b.org == org && theirs(b.project));
    let none = Takes {
        without_review: WithoutReview::Nothing,
        ..Takes::default()
    };
    mine.fold(none, |t, b| Takes {
        macros: t.macros || b.macros,
        programs: t.programs || b.programs,
        without_review: t.without_review.max(b.without_review),
    })
}
/// What one project takes, besides scripts.
pub(crate) fn takes_in(state: &AppState, org: Uuid, project: Uuid) -> Takes {
    let service = state.intake.as_ref();
    let binding = service.and_then(|s| s.binding(org, project));
    binding.map_or(Takes::default(), Binding::takes)
}
pub(crate) fn takes_uploads(state: &AppState, org: Uuid, project: Uuid) -> bool {
    service(state).is_ok_and(|s| s.binding(org, project).is_some())
}
/// Every project that this person's pages offer for uploads, with its name.
pub(crate) async fn projects(state: &AppState, p: &Principal) -> Result<Vec<(Uuid, String)>> {
    projects_where(state, p, |project| uploads_to(p, project)).await
}
/// The ones that Help tells them about. With any role for the whole organisation that's all of them, whatever else they have.
pub(crate) async fn projects_to_read_about(
    state: &AppState,
    p: &Principal,
) -> Result<Vec<(Uuid, String)>> {
    let about = |project| !p.only_in_projects() || p.allows_in(Action::Submit, project);
    projects_where(state, p, about).await
}
async fn projects_where(
    state: &AppState,
    p: &Principal,
    offers: impl Fn(Uuid) -> bool,
) -> Result<Vec<(Uuid, String)>> {
    let tenant = state.store.acting_for(p);
    let mut projects = vec![];
    let theirs = |b: &&Binding| b.org == p.org_id && offers(b.project);
    for b in service(state)?.bindings.iter().filter(theirs) {
        if let Some(name) = tenant.project_name(b.project).await? {
            projects.push((b.project, name));
        }
    }
    Ok(projects)
}
/// Whether this person's pages talk about uploading to a project. Whoever may upload somewhere only hears about the projects where
/// they may. It doesn't say that they may: an auditor of the whole organisation reads about it too.
fn uploads_to(p: &Principal, project: Uuid) -> bool {
    match p.allows_somewhere(Action::Submit) {
        true => p.allows_in(Action::Submit, project),
        false => !p.only_in_projects(),
    }
}
/// The policies that uploads use now.
pub(crate) fn policies_in_use(state: &AppState, org: Uuid) -> Vec<InUse> {
    let bindings = state.intake.iter().flat_map(|s| s.bindings.iter());
    let of = |b: &Binding| {
        let uses = b.uses().into_iter();
        let all = uses.map(|(name, uses)| (b.project, name.to_string(), uses));
        all.collect::<Vec<_>>()
    };
    bindings.filter(|b| b.org == org).flat_map(of).collect()
}
/// Why a key that uploads need doesn't sign.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Stops {
    /// The authority revoked its certificate, so Brigalow turned it off.
    Revoked,
    Off,
    Ended,
    /// Nobody can say whether its certificate was revoked. Files wait, and nothing is lost.
    Unknown,
    /// Somebody turned the key off where it's kept, such as in Azure. Files wait here too.
    KeptOff,
}
impl Stops {
    /// Whether files only wait until it's put right.
    pub(crate) fn waits(self) -> bool {
        matches!(self, Self::Unknown | Self::KeptOff)
    }
}
/// A policy whose key doesn't sign.
#[derive(Debug, Clone)]
pub(crate) struct Silent {
    pub project: Uuid,
    pub policy: String,
    pub key: Uuid,
    pub why: Stops,
}
/// A warning for people before they upload.
#[derive(Debug, Clone)]
pub struct NoKey {
    pub heading: Cow<'static, str>,
    pub why: Cow<'static, str>,
    /// What to do about it.
    pub then: &'static str,
}
pub(crate) const WAIT: &str = "Wait until that\u{2019}s fixed before you upload, or you\u{2019}ll have to upload again. Ask your administrator when it will be ready.";
/// The same when only some kinds of file need that key.
pub(crate) const WAIT_WITH_THOSE: &str = "Wait until that\u{2019}s fixed before you upload one, or you\u{2019}ll have to upload it again. Other files are signed as usual. Ask your administrator when it will be ready.";
pub(crate) const STILL_UPLOAD: &str = "You can still upload. Files are checked and reviewed as usual, then wait for up to a day until that\u{2019}s fixed. Ask your administrator if it takes longer.";
/// The policies that uploads need.
struct Needed<'a> {
    used: usize,
    /// The ones that don't sign.
    found: Vec<&'a Silent>,
    /// If that stops only this kind of file, and the rest are signed as usual.
    only: Option<Kind>,
}
/// `kind` is for one file, which needs fewer of them.
fn needed<'a>(
    bindings: &[Binding],
    org: Uuid,
    (project, kind): (Option<Uuid>, Option<Kind>),
    stopped: &'a [Silent],
) -> Needed<'a> {
    let (mut used, mut found, mut stops) = (0, vec![], vec![]);
    let here = |b: &&Binding| b.org == org && project.is_none_or(|p| b.project == p);
    for b in bindings.iter().filter(here) {
        for (name, uses) in b.needs(kind) {
            used += 1;
            let of = |s: &&Silent| s.project == b.project && s.policy == name;
            if let Some(silent) = stopped.iter().find(of) {
                found.push(silent);
                stops.push(uses);
            }
        }
    }
    // In another project, the same kind may still be signed.
    let one = bindings.iter().filter(here).count() == 1 && found.len() < used;
    let only = match stops[..] {
        [Uses {
            macros: true,
            programs: false,
            ..
        }] if one => Some(Kind::Macros),
        [Uses {
            macros: false,
            programs: true,
            ..
        }] if one => Some(Kind::Program),
        _ => None,
    };
    Needed { used, found, only }
}
/// What that means for everybody, and whether files only wait.
fn heading(Needed { used, found, only }: &Needed) -> Option<(&'static str, bool)> {
    let waiting = found.iter().filter(|s| s.why.waits()).count();
    let dead = found.len() - waiting;
    Some(match (dead, waiting) {
        (0, 0) => return None,
        (0, n) if n == *used => ("Files have to wait before they\u{2019}re signed", true),
        (0, _) => match only {
            Some(Kind::Macros) => (
                "Office macros have to wait before they\u{2019}re signed",
                true,
            ),
            Some(Kind::Program) => ("Programs have to wait before they\u{2019}re signed", true),
            _ => ("Some files have to wait before they\u{2019}re signed", true),
        },
        (n, _) if n == *used => ("Nothing can be signed right now", false),
        _ => match only {
            Some(Kind::Macros) => ("Office macros can\u{2019}t be signed right now", false),
            Some(Kind::Program) => ("Programs can\u{2019}t be signed right now", false),
            _ => ("Some files can\u{2019}t be signed right now", false),
        },
    })
}
/// What to tell people before they upload, from the configured bindings and the policies whose key doesn't sign.
fn no_key_notice(
    bindings: &[Binding],
    org: Uuid,
    of: (Option<Uuid>, Option<Kind>),
    stopped: &[Silent],
) -> Option<NoKey> {
    let needed = needed(bindings, org, of, stopped);
    let (heading, waits) = heading(&needed)?;
    let any = |which: &[Stops]| needed.found.iter().any(|s| which.contains(&s.why));
    // Whoever turned it off, and why, is for the people who look after keys.
    let why = match (any(&[Stops::Off, Stops::Revoked]), any(&[Stops::Ended])) {
        _ if waits && any(&[Stops::KeptOff]) => {
            "The signing key has been turned off where your organisation keeps it."
        }
        _ if waits => "Brigalow can\u{2019}t tell whether a signing certificate was revoked.",
        (_, false) => "Your organisation has turned off a signing key.",
        (false, _) => "A signing certificate has expired.",
        _ => {
            "Your organisation has turned off a signing key, and a signing certificate has expired."
        }
    };
    Some(NoKey {
        heading: heading.into(),
        why: why.into(),
        then: match needed.only {
            _ if waits => STILL_UPLOAD,
            Some(_) => WAIT_WITH_THOSE,
            None => WAIT,
        },
    })
}
/// One key that doesn't sign, for the people who can do something about it.
pub(crate) struct HaltedKey {
    pub id: Uuid,
    pub short: String,
    pub why: Stops,
}
/// The same warning, for them.
pub(crate) struct Halt {
    pub heading: &'static str,
    /// Files only wait. Nothing has failed because of it yet.
    pub waits: bool,
    pub keys: Vec<HaltedKey>,
    /// Where the authority's lists should be.
    pub lists: String,
}
impl Halt {
    pub(crate) fn has(&self, why: Stops) -> bool {
        self.keys.iter().any(|k| k.why == why)
    }
    /// Without the ones whose certificate has ended, for a page that says so already.
    pub(crate) fn without_ended(mut self) -> Option<Self> {
        self.keys.retain(|k| k.why != Stops::Ended);
        (!self.keys.is_empty()).then_some(self)
    }
}
fn halt_notice(
    bindings: &[Binding],
    org: Uuid,
    stopped: &[Silent],
    lists: &[String],
) -> Option<Halt> {
    let needed = needed(bindings, org, (None, None), stopped);
    let (heading, waits) = heading(&needed)?;
    let mut keys: Vec<HaltedKey> = vec![];
    for s in needed.found {
        if !keys.iter().any(|k| k.id == s.key) {
            keys.push(HaltedKey {
                id: s.key,
                short: crate::manage::short_id(s.key),
                why: s.why,
            });
        }
    }
    Some(Halt {
        heading,
        waits,
        keys,
        lists: lists.join(" and "),
    })
}
/// The policies whose key doesn't sign, and why. Only what uploads use is looked into.
async fn stopped(state: &AppState, org: Uuid) -> Result<Vec<Silent>> {
    let (tenant, now) = (state.store.whole(org, Why::Keys), crate::auth::now());
    let active = tenant.active_keys().await?;
    let said = crate::revocation::said(state, &tenant, org, &active).await?;
    let why = |key: &Uuid| {
        let of = |set: &std::collections::HashSet<Uuid>| set.contains(key);
        match (of(&said.revoked), of(&said.kept_off), of(&said.unknown)) {
            (true, ..) => Stops::Revoked,
            (_, true, _) => Stops::KeptOff,
            (.., true) => Stops::Unknown,
            _ => Stops::Ended,
        }
    };
    let stuck: Vec<Uuid> = active
        .iter()
        .filter(|k| crate::manage::has_ended(k, now) || why(&k.key.id) != Stops::Ended)
        .map(|k| k.key.id)
        .collect();
    let in_use = policies_in_use(state, org);
    let rows = tenant.policies_without_a_key(&stuck).await?.into_iter();
    let rows: Vec<_> = rows
        .filter(|(project, name, ..)| in_use.iter().any(|(p, n, _)| p == project && n == name))
        .collect();
    let mut off = vec![];
    for (_, _, key, _) in rows.iter().filter(|r| r.3) {
        if !off.iter().any(|k: &KeyRecord| k.key.id == *key) {
            off.extend(tenant.key(*key).await?);
        }
    }
    let gone = crate::revocation::said(state, &tenant, org, &off).await?;
    let all = rows.into_iter().map(|(project, policy, key, off)| Silent {
        project,
        policy,
        key,
        why: match off {
            true if gone.revoked.contains(&key) => Stops::Revoked,
            true => Stops::Off,
            false => why(&key),
        },
    });
    Ok(all.collect())
}
/// Whether uploads can use this policy for that.
pub(crate) fn fits(policy: &Policy, uses: Uses) -> bool {
    policy.purpose == Purpose::Intake && (!uses.by_a_person() || policy.approval.is_some())
}
/// A project that people can upload to, and that can't sign everything yet because nobody has made what the settings name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Unready {
    pub project: Uuid,
    /// The policies that aren't there, or that uploads can't use.
    pub policies: Vec<String>,
    /// It has no key yet either, and a policy needs one.
    pub needs_key: bool,
    /// Nothing at all can be signed there, or nothing of the kind that was asked about.
    pub nothing: bool,
}
impl Unready {
    /// Who has to do what, for the start of a sentence.
    pub(crate) fn who(&self) -> &'static str {
        match (self.needs_key, self.policies.len()) {
            (true, _) => "A key custodian has to add the project\u{2019}s signing key, and then an administrator has to make its policies.",
            (false, 1) => "An administrator still has to make one of the project\u{2019}s policies.",
            (false, _) => "An administrator still has to make the project\u{2019}s policies.",
        }
    }
}
fn unready(
    bindings: &[Binding],
    (project, kind): (Option<Uuid>, Option<Kind>),
    policies: &[Policy],
    with_a_key: &[Uuid],
) -> Vec<Unready> {
    let here = |b: &&Binding| project.is_none_or(|p| b.project == p);
    let look = |b: &Binding| {
        let needs: Vec<_> = b.needs(kind).collect();
        let there = |name: &str, uses: Uses| {
            let named = |p: &&Policy| p.project == b.project && p.name == name;
            policies.iter().filter(named).any(|p| fits(p, uses))
        };
        let missing = needs.iter().filter(|(name, uses)| !there(name, *uses));
        let missing: Vec<String> = missing.map(|(name, _)| (*name).to_string()).collect();
        (!missing.is_empty()).then(|| Unready {
            project: b.project,
            nothing: missing.len() == needs.len(),
            policies: missing,
            needs_key: !with_a_key.contains(&b.project),
        })
    };
    bindings.iter().filter(here).filter_map(look).collect()
}
/// The projects with a key that uploads could use.
async fn with_a_key(tenant: &brigalow_store::Whole) -> Result<Vec<Uuid>> {
    let active = tenant.active_keys().await?.into_iter();
    let active = active.filter(|k| k.key.purpose == Purpose::Intake);
    Ok(active.map(|k| k.project).collect())
}
/// Which of these projects can't sign everything yet.
pub(crate) async fn not_ready(
    state: &AppState,
    org: Uuid,
    theirs: impl Fn(Uuid) -> bool,
) -> Result<Vec<Unready>> {
    let bindings = state.intake.iter().flat_map(|s| s.bindings());
    let bindings: Vec<Binding> = bindings
        .filter(|b| b.org == org && theirs(b.project))
        .cloned()
        .collect();
    let tenant = state.store.whole(org, Why::Keys);
    let found = unready(&bindings, (None, None), &tenant.policies().await?, &[]);
    if found.is_empty() {
        return Ok(found);
    }
    let keys = with_a_key(&tenant).await?;
    let known = |u: Unready| Unready {
        needs_key: !keys.contains(&u.project),
        ..u
    };
    Ok(found.into_iter().map(known).collect())
}
/// Why a file of this kind can't be taken for a project yet. It would be checked and maybe approved, and then end with nothing to show
/// for it. So whoever sends it hears now, and keeps the file. A build sends it again the next time it runs.
async fn too_early(
    state: &AppState,
    org: Uuid,
    project: Uuid,
    kind: Kind,
) -> Result<Option<String>> {
    let Some(binding) = state.intake.as_ref().and_then(|s| s.binding(org, project)) else {
        return Ok(None);
    };
    let tenant = state.store.whole(org, Why::Keys);
    let mut policies = vec![];
    for (name, _) in binding.needs(Some(kind)) {
        policies.extend(tenant.policy_named(project, name).await?);
    }
    let one = std::slice::from_ref(binding);
    let found = unready(one, (None, Some(kind)), &policies, &[]).pop();
    let Some(mut found) = found.filter(|u| u.nothing) else {
        return Ok(None);
    };
    found.needs_key = !with_a_key(&tenant).await?.contains(&project);
    // The other kinds may well be signed already, if this one has a policy of its own.
    let which = match kind {
        Kind::Macros if binding.macro_policy.is_some() => "Office macros",
        Kind::Program if binding.program_policy.is_some() => "Programs",
        _ => "Files",
    };
    Ok(Some(format!(
        "{which} for this project can\u{2019}t be signed yet. {} Send it again after that.",
        found.who()
    )))
}
/// When uploads are refused until a project is set up.
pub(crate) const NOT_TAKEN: &str = "Brigalow doesn\u{2019}t take them until that\u{2019}s done. Ask your administrator when it will be ready.";
/// What people read before they upload, if their project isn't ready. `names` has each project's name.
fn not_yet(of: usize, unready: &[Unready], names: &[(Uuid, String)]) -> Option<NoKey> {
    let first = unready.first()?;
    let nothing = unready.iter().all(|u| u.nothing);
    let heading = match nothing {
        true if unready.len() == of => "Files can\u{2019}t be signed here yet".into(),
        true => {
            let which = unready.iter().map(|u| u.project);
            let which = crate::teams::named(names, which);
            format!("Files for {which} can\u{2019}t be signed yet").into()
        }
        false => "Some files can\u{2019}t be signed yet".into(),
    };
    let why = match unready {
        [one] => one.who(),
        _ if unready.iter().any(|u| u.needs_key) => {
            "Key custodians and administrators still have to set up signing for these projects."
        }
        _ => "An administrator still has to make the policies of these projects.",
    };
    let why: Cow<'static, str> = match (of, unready) {
        // With several projects to choose from, they have to know which one it's about.
        (2.., [_]) if !nothing => {
            let name = crate::teams::named(names, [first.project]);
            format!("This is about {name}. {why}").into()
        }
        _ => why.into(),
    };
    Some(NoKey {
        heading,
        why,
        then: match nothing {
            true => NOT_TAKEN,
            false => WAIT,
        },
    })
}
/// What to tell people before they upload, if a key that uploads need can't sign.
pub(crate) async fn no_key(
    state: &AppState,
    p: &Principal,
    project: Option<Uuid>,
) -> Result<Option<NoKey>> {
    no_key_for(state, p, project, None).await
}
/// The same for one kind of file, or for all of them.
async fn no_key_for(
    state: &AppState,
    p: &Principal,
    project: Option<Uuid>,
    kind: Option<Kind>,
) -> Result<Option<NoKey>> {
    let Some(service) = state.intake.as_ref() else {
        return Ok(None);
    };
    let org = p.org_id;
    // A key in somebody else's project is none of their business, and doesn't stop them.
    let theirs = |b: &&Binding| match project {
        Some(project) => b.project == project,
        None => uploads_to(p, b.project),
    };
    let bindings = service.bindings.iter().filter(|b| b.org == org);
    let bindings: Vec<Binding> = bindings.filter(theirs).cloned().collect();
    if bindings.is_empty() {
        return Ok(None);
    }
    if crate::manage::setup(state, org).await?.is_some() {
        return Ok(Some(NoKey {
            heading: "Signing isn\u{2019}t set up yet".into(),
            why: "Brigalow has no working key or signing policies, so nothing can be signed."
                .into(),
            then: WAIT,
        }));
    }
    let stopped = stopped(state, org).await?;
    let of = (project, kind);
    let stopped = no_key_notice(&bindings, org, of, &stopped);
    let tenant = state.store.whole(org, Why::Keys);
    let mut missing = unready(&bindings, of, &tenant.policies().await?, &[]);
    if missing.is_empty() {
        return Ok(stopped);
    }
    let keys = with_a_key(&tenant).await?;
    missing
        .iter_mut()
        .for_each(|u| u.needs_key = !keys.contains(&u.project));
    let names = tenant.projects().await?;
    let yet = not_yet(bindings.len(), &missing, &names);
    Ok(match (stopped, yet) {
        // A key that's off is the bigger news, and they need to know both.
        (Some(one), Some(other)) => Some(NoKey {
            why: format!("{} {}. {}", one.why, other.heading, other.why).into(),
            ..one
        }),
        (one, other) => one.or(other),
    })
}
/// The same for people who look after keys and policies, with which key it is and why.
pub(crate) async fn halt(state: &AppState, p: &Principal) -> Result<Option<Halt>> {
    let org = p.org_id;
    let Some(service) = state.intake.as_ref().filter(|_| enabled(state, org)) else {
        return Ok(None);
    };
    let theirs = |project| crate::manage::may_see_in(p, project);
    let bindings = service.bindings.iter().filter(|b| theirs(b.project));
    let bindings: Vec<Binding> = bindings.cloned().collect();
    let mut stopped = stopped(state, org).await?;
    stopped.retain(|s| theirs(s.project));
    let lists = state.portal.revocation.as_ref();
    let lists = lists.map(|l| l.names()).unwrap_or_default();
    Ok(halt_notice(&bindings, org, &stopped, &lists))
}
/// Uploads hold a lot of memory while they're read, so they take turns.
pub(crate) async fn turn(state: &AppState) -> Result<tokio::sync::SemaphorePermit<'_>> {
    let turn = service(state)?.uploads.acquire().await;
    turn.map_err(|_| WebError(StatusCode::SERVICE_UNAVAILABLE))
}
/// A turn at downloading a folder, for as long as the download lasts.
pub(crate) async fn zip_turn(state: &AppState) -> Result<tokio::sync::OwnedSemaphorePermit> {
    let turn = service(state)?.zips.clone().acquire_owned().await;
    turn.map_err(|_| WebError(StatusCode::SERVICE_UNAVAILABLE))
}
/// The policies that files go to a person under now, in one project or in all, each with what to call it.
pub(crate) async fn reviewing_policies(
    state: &AppState,
    p: &Principal,
    names: &[(Uuid, String)],
    only: Option<Uuid>,
) -> Result<Vec<(String, brigalow_core::policy::Policy)>> {
    let tenant = state.store.acting_for(p);
    let mut in_use = policies_in_use(state, p.org_id);
    in_use.retain(|(project, _, uses)| {
        uses.by_a_person()
            && p.allows_in(Action::Read, *project)
            && only.is_none_or(|one| one == *project)
    });
    let mut all: Vec<(String, brigalow_core::policy::Policy)> = vec![];
    for (project, name, _) in in_use {
        if all
            .iter()
            .any(|(_, a)| a.project == project && a.name == name)
        {
            continue;
        }
        if let Some(policy) = tenant.policy_named(project, &name).await? {
            let several = names.len() > 1;
            let project = names.iter().find(|(id, _)| *id == project && several);
            let called = match project {
                Some((_, project)) => format!("{name} in {project}"),
                None => name,
            };
            all.push((called, policy));
        }
    }
    Ok(all)
}
/// Whether some files go to particular people instead of anyone with the Approver role.
pub(crate) async fn names_reviewers(state: &AppState, p: &Principal) -> Result<bool> {
    let tenant = state.store.acting_for(p);
    let in_use = policies_in_use(state, p.org_id).into_iter();
    let in_use = in_use.filter(|(project, ..)| p.allows_in(Action::Read, *project));
    for (project, name, _) in in_use.filter(|(.., uses)| uses.by_a_person()) {
        let policy = tenant.policy_named(project, &name).await?;
        let rule = policy.and_then(|p| p.approval);
        if rule.is_some_and(|r| !r.any_reviewer()) {
            return Ok(true);
        }
    }
    Ok(false)
}
#[rustfmt::skip]
pub(crate) fn routes() -> Vec<crate::routes::Route> {
    use crate::routes::{Route, Rule::{Closed, Many, Nothing, One}, Thing::{File, Project}};
    const MOST: usize = MAX_UPLOAD_BYTES + 65536;
    vec![
        Route::get("/orgs/{org}/scripts", Many, list).takes(MOST),
        Route::post("/orgs/{org}/scripts", One(Project), upload_form).takes(MOST),
        Route::get("/orgs/{org}/scripts/{id}", One(File), page),
        Route::get("/orgs/{org}/scripts/{id}/now", One(File), now_page),
        Route::get("/static/waiting.js", Nothing, waiting_js),
        Route::post("/orgs/{org}/scripts/{id}/read", One(File), crate::again::read),
        Route::post("/orgs/{org}/scripts/{id}/check-again", One(File), crate::again::check_script),
        Route::get("/orgs/{org}/scripts/{id}/downloads", One(File), crate::downloads::page),
        Route::post("/orgs/{org}/scripts/{id}/stop", One(File), crate::again::stop),
        Route::post("/orgs/{org}/scripts/{id}/hold", Closed(crate::routes::ADMINISTRATOR), crate::retention::hold),
        Route::get("/orgs/{org}/scripts/{id}/download", One(File), download_page),
        Route::get("/orgs/{org}/scripts/{id}/attestation", One(File), attestation_page),
        Route::get("/orgs/{org}/scripts/{id}/original", One(File), original_page),
        Route::post(UPLOAD, One(Project), upload_api),
        Route::post(KNOWN, One(Project), known_api),
        Route::get(STATUS, One(File), status_api),
        Route::get(SIGNED, One(File), download_api),
        Route::get(ATTESTATION, One(File), attestation_api),
    ]
}
/// Whose uploads to list for this person: only their own, unless they see what others sent too. With a role in a project, the
/// database leaves out the other projects.
pub(crate) fn whose(p: &Principal) -> Option<&str> {
    (!p.sees_others()).then_some(p.actor.as_str())
}
/// One upload, for somebody who may see it: whoever sent it, and the reviewers, auditors and administrators of its project.
pub(crate) async fn visible(state: &AppState, p: &Principal, id: Uuid) -> Result<Listed> {
    let mut listed = state
        .store
        .acting_for(p)
        .intake_only(id)
        .await?
        .ok_or(WebError(StatusCode::NOT_FOUND))?;
    crate::again::mark(state, p.org_id, std::iter::once(&mut listed)).await?;
    if !p.permits_scope(listed.intake.project, None)
        || !(p.sees_all_in(listed.intake.project) || listed.intake.principal.actor == p.actor)
    {
        return Err(WebError(StatusCode::NOT_FOUND));
    }
    Ok(listed)
}
async fn waiting_js() -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
        include_str!("../static/waiting.js"),
    )
}
/// The same request, as one that a page sends by itself. It never counts as using the session, whatever it says.
pub(crate) fn by_itself(headers: &HeaderMap) -> HeaderMap {
    let mut headers = headers.clone();
    headers.insert("hx-request", header::HeaderValue::from_static("true"));
    headers
}
/// What a page that waits for a reviewer would say now, in a few words. It's different once somebody has decided.
fn now_says(listed: &Listed) -> String {
    let decisions = listed.request.iter().flat_map(|r| &r.decisions);
    let count = decisions.filter(|d| d.counts).count();
    format!("{} {count}", outcome::state(listed))
}
/// A page that waits for a reviewer asks for this every minute or two, because the page itself takes far more work.
async fn now_page(
    State(state): State<AppState>,
    Path((org, id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
) -> Result<String> {
    service(&state)?;
    let session = web::session(&state, &by_itself(&headers), org).await?;
    if !session.principal.has_a_role() {
        return Err(WebError(StatusCode::FORBIDDEN));
    }
    Ok(now_says(&visible(&state, &session.principal, id).await?))
}
/// The file itself. Check that this person can see it first.
async fn content(state: &AppState, p: &Principal, id: Uuid) -> Result<Vec<u8>> {
    let found = state.store.acting_for(p).intake(id).await?;
    let (_, content) = found.ok_or(WebError(StatusCode::NOT_FOUND))?;
    content.ok_or(WebError(StatusCode::GONE))
}
/// The page where this person can read a request: the script's own page if it has one.
pub(crate) async fn page_for(state: &AppState, p: &Principal, id: Uuid) -> String {
    let script = enabled(state, p.org_id) && visible(state, p, id).await.is_ok();
    let page = if script { "scripts" } else { "requests" };
    format!("/orgs/{}/{page}/{id}", p.org_id)
}
/// Kinds that Brigalow doesn't sign, though Windows can check a signature that something else puts on one. Tested on real
/// Windows by scripts/windows/test_report.ps1.
pub(crate) const WINDOWS_CHECKS: [&str; 5] = ["vbs", "vbe", "js", "jse", "wsf"];
/// What to do about a file that can run something, or hold something that can, and that Brigalow never signs. Nobody has
/// looked inside it, so this can't say that it does.
fn other_kind(end: &str) -> Option<String> {
    Some(match end {
        "bat" | "cmd" => format!("Brigalow doesn\u{2019}t sign .{end} files, and Windows can\u{2019}t check a signature on one. Rewrite it in PowerShell. App Control can\u{2019}t stop it, only the programs it starts."),
        "hta" | "wsh" => format!("Brigalow doesn\u{2019}t sign .{end} files, and Windows can\u{2019}t check a signature on one. Rewrite it in PowerShell, or stop it with App Control."),
        _ if WINDOWS_CHECKS.contains(&end) => format!("Brigalow doesn\u{2019}t sign .{end} files, but Windows can check a signature on one. Rewrite it in PowerShell, or stop it with App Control."),
        "reg" => "Brigalow doesn\u{2019}t sign .reg files, and Windows can\u{2019}t check a signature on one. Make the change with Group Policy or a PowerShell script instead.".into(),
        "accdb" | "mdb" | "accda" => "Brigalow doesn\u{2019}t sign Access databases, and can\u{2019}t tell whether this one has macros or code. Ask its owner. If people need it, keep it in a trusted location that only a few people can change.".into(),
        "accde" | "mde" => "Brigalow doesn\u{2019}t sign Access databases, and nobody can read any code in this kind. Ask its owner for the original. If people need it, keep it in a trusted location that only a few people can change.".into(),
        "otm" => "Brigalow doesn\u{2019}t sign Outlook macros. Outlook keeps one person\u{2019}s macros in a file called VbaProject.otm. Ask whose it is. If they need the macros, they can sign them in Outlook\u{2019}s macro editor with a certificate of their own. If not, close Outlook and delete the file.".into(),
        "vsdm" | "vssm" | "vstm" => format!("Brigalow doesn\u{2019}t sign Visio files, and didn\u{2019}t look for macros in this one. Ask its owner. If it doesn\u{2019}t need any, save it as .{}x in Visio.", &end[..3]),
        "mpp" | "mpt" => "Brigalow doesn\u{2019}t sign Project files, and can\u{2019}t tell whether this one has macros. Ask its owner. If it has some that nobody needs, delete them in Project.".into(),
        "py" | "pyw" => format!("Brigalow doesn\u{2019}t sign .{end} files, and Windows can\u{2019}t check a signature on one. Rewrite it in PowerShell, or keep it where only a few people can change it. Where nobody needs Python, App Control can stop Python itself."),
        _ => return None,
    })
}
/// Why a file with this name can't be uploaded, and what to do about it.
pub(crate) fn refusal(name: &str, takes: Takes) -> Option<String> {
    let end = name.rsplit_once('.').map_or("", |(_, end)| end);
    let end = end.to_lowercase();
    if !takes.kind(intake::kind(name)) {
        let what = match intake::kind(name) {
            Kind::Program => "programs and installers",
            _ => "Office macros",
        };
        return Some(format!("Signing {what} isn\u{2019}t turned on for this project. Ask your administrator if you need it."));
    }
    if intake::valid_name(name) {
        return None;
    }
    if intake::file_type(name).is_some() && name.len() > intake::LONGEST_NAME {
        return Some(
            "The name is too long. Rename the file, with at most 200 letters, and keep the ending."
                .into(),
        );
    }
    if intake::file_type(name).is_some() {
        return Some("Rename the file using only letters, numbers, spaces, dots, dashes, underscores and brackets ( ).".into());
    }
    match end.as_str() {
        "sys" if takes.programs => return Some("Windows drivers need Microsoft\u{2019}s own signature, so Brigalow can\u{2019}t sign them.".into()),
        "zip" | "7z" | "cab" | "iso" if takes.programs => return Some(format!("Brigalow can\u{2019}t sign a .{end} file. Take out the programs and installers inside it, and upload those.")),
        "msix" | "appx" | "msixbundle" | "msp" | "cat" if takes.programs => return Some(format!("Brigalow can\u{2019}t sign .{end} files yet. It can sign .exe, .dll, .ocx and .msi files.")),
        _ => {}
    }
    let only = || {
        let mut all = vec!["PowerShell files (.ps1, .psm1, .psd1 or .ps1xml)"];
        if takes.macros {
            all.push("Office files with macros (such as .docm, .xlsm or .pptm)");
        }
        if takes.programs {
            all.push("programs and installers (.exe, .dll, .ocx or .msi)");
        }
        let last = all.pop().unwrap_or_default();
        match all.is_empty() {
            true => format!("Only {last} can be signed."),
            false => format!("Only {} and {last} can be signed.", all.join(", ")),
        }
    };
    if let Some(why) = other_kind(&end) {
        return Some(why);
    }
    if !takes.macros {
        return Some(only());
    }
    let newer = match end.as_str() {
        "docx" | "dotx" | "xlsx" | "xltx" | "pptx" | "potx" => {
            return Some(format!(
            "Files ending in .{end} can\u{2019}t have macros, so there\u{2019}s nothing to sign."
        ))
        }
        "doc" => "docm",
        "dot" => "dotm",
        "xls" | "xlsb" => "xlsm",
        "xlt" => "xltm",
        "xla" => "xlam",
        "ppt" => "pptm",
        "pps" => "ppsm",
        "pot" => "potm",
        "ppa" => "ppam",
        _ => return Some(only()),
    };
    Some(format!("Brigalow can\u{2019}t sign macros in .{end} files. In Office, use Save As to save it as .{newer}, then upload that."))
}
/// What the uploader says about a file.
#[derive(Clone, Default)]
pub(crate) struct Said {
    pub(crate) reference: Option<String>,
    pub(crate) origin: Option<String>,
}
impl Said {
    pub(crate) fn new(reference: Option<&str>, origin: Option<&str>) -> Self {
        Self {
            reference: reference.and_then(|r| crate::people::clean(r, 100)),
            origin: origin.and_then(|o| crate::people::clean(o, 500)),
        }
    }
}
pub(crate) struct Accepted {
    id: Uuid,
    /// See [`unix_line_ends`].
    unix: bool,
}
/// Why a file in a folder wasn't taken, when Windows couldn't tell its name from another one's.
pub(crate) const TWIN: &str = "Another file in this folder has the same name, apart from capital letters. Windows can keep only one of them. If you have both, rename one. Then send them as a new folder.";
/// How the reason starts when someone has sent as much as they can in a day. A folder keeps only the reason.
const SPENT: &str = "You\u{2019}ve sent as much as one person or build can in 24 hours";
pub(crate) fn spent(gb: u32) -> String {
    format!("{SPENT}, which is {gb} GB. This file is fine, so send it again tomorrow. If you can\u{2019}t wait, ask your administrator to raise the limit. If a build did this, check that it isn\u{2019}t sending the same big file again and again.")
}
/// Whether that's why a file in a folder was left out. It isn't like the others, because nothing is wrong with the file.
pub(crate) fn is_spent(reason: &str) -> bool {
    reason.starts_with(SPENT)
}
/// Why a file wasn't taken.
pub(crate) enum Refused {
    /// Something about the file, in words for whoever sent it.
    Because(String),
    /// They have too many waiting. The same file will be fine later.
    Full,
    /// They've sent as much as anyone can in a day: this many GB.
    Spent(u32),
    /// The last version of it in this folder is still being checked or reviewed.
    Undecided,
    /// Nobody has set up signing for the project yet. Nothing is wrong with the file.
    TooEarly(String),
    /// It isn't their fault, and trying again might work.
    Broken,
}
impl From<String> for Refused {
    fn from(why: String) -> Self {
        Self::Because(why)
    }
}
impl Refused {
    fn message(self) -> String {
        match self {
            Self::Because(why) | Self::TooEarly(why) => why,
            Self::Full => "You have 50 files waiting. Try again when some have finished.".into(),
            Self::Spent(gb) => spent(gb),
            Self::Broken | Self::Undecided => "The upload could not be saved. Try again.".into(),
        }
    }
}
/// Whether any line ends the way Mac and Linux files do. A signature always uses Windows line endings, so the
/// signed copy of such a script has both kinds. Notepad, Visual Studio Code and Git can make them all the same,
/// which breaks the signature. See docs/proof/downloads-and-changes.
fn unix_line_ends(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut each = bytes.iter().enumerate();
    each.any(|(i, b)| *b == b'\n' && (i == 0 || bytes[i - 1] != b'\r'))
}
/// `place` is where it goes in this person's folder, if it came with one.
pub(crate) async fn accept(
    state: &AppState,
    p: &Principal,
    project: Uuid,
    name: &str,
    said: Said,
    content: Vec<u8>,
    place: Option<Place<'_>>,
) -> std::result::Result<Accepted, Refused> {
    if let Some(reason) = refusal(name, takes_in(state, p.org_id, project)) {
        return Err(reason.into());
    }
    let early = too_early(state, p.org_id, project, intake::kind(name)).await;
    if let Some(why) = early.map_err(|_| Refused::Broken)? {
        return Err(Refused::TooEarly(why));
    }
    let service = state.intake.as_ref();
    let gb_a_day = service.map_or(intake::GB_A_DAY, |s| s.gb_a_day);
    let most = intake::most_bytes(name);
    if content.is_empty() {
        return Err(
            "This file is empty. Check that it was saved, then upload it again."
                .to_string()
                .into(),
        );
    }
    if content.len() > most {
        return Err(format!(
            "This file is too big. One like this can be {} MB at most.",
            most / 1_048_576
        )
        .into());
    }
    let program = intake::kind(name) == Kind::Program;
    if program && said.origin.is_none() {
        return Err("Say where this came from, then upload it again. Reviewers can\u{2019}t read a program, so they need to know.".to_string().into());
    }
    let access = state
        .store
        .acting_for(p)
        .access(p.credential_owner.as_ref().unwrap_or(&p.actor))
        .await
        .map_err(|_| Refused::Broken)?;
    if let (Some(allowed), Some(kind)) = (access.file_types, intake::file_type(name)) {
        if !allowed.iter().any(|a| a == kind) {
            let kind = crate::users::endings(&[kind.to_string()]);
            return Err(format!("You aren\u{2019}t allowed to upload {kind} files. Ask your administrator if you need to.").into());
        }
    }
    // Unpacking a large Office file takes a moment, so it mustn't hold up everyone else.
    let file = name.to_string();
    let (checked, unix, content) = tokio::task::spawn_blocking(move || {
        let checked = artifact::check(&file, &content);
        let script = intake::kind(&file) == Kind::Script;
        let text = artifact::source(&file, &content).filter(|_| script && checked.is_ok());
        (checked, text.is_some_and(|t| unix_line_ends(&t)), content)
    })
    .await
    .map_err(|_| office::OfficeError::Damaged.to_string())?;
    checked?;
    let record = Intake {
        id: Uuid::new_v4(),
        project,
        name: name.into(),
        sha256: format!("{:x}", Sha256::digest(&content)),
        size: content.len(),
        principal: p.as_sender(project),
        state: intake::State::Scanning,
        report: None,
        verdict: None,
        failure: None,
        reference: said.reference,
        // Only a program needs it, and only its page shows it.
        origin: said.origin.filter(|_| program),
        compared: None,
        checked_by: None,
        starts: None,
    };
    state
        .store
        .acting_for(p)
        .create_intake(&record, &content, place, gb_a_day)
        .await
        .map_err(|e| match e {
            brigalow_store::Error::Conflict => Refused::Full,
            brigalow_store::Error::Kept => Refused::Undecided,
            brigalow_store::Error::Twin => Refused::Because(TWIN.into()),
            brigalow_store::Error::Spent => Refused::Spent(gb_a_day),
            _ => Refused::Broken,
        })?;
    let (id, folder) = (record.id, place.is_some());
    // Listed before the checks are started, so there's never a moment when nobody has it.
    let working = state.intake.as_ref().map(|s| s.start(id));
    let state = state.clone();
    tokio::spawn(async move {
        // The database has the content now. Waiting uploads don't hold it in memory as well.
        drop(content);
        let _working = working;
        if let Err(why) = process(&state, record, folder).await {
            tracing::warn!(%id, %why, "script intake interrupted");
        }
    });
    Ok(Accepted { id, unix })
}
/// Says which files this server has in hand, and carries on with any that another one had when it stopped.
pub async fn resume(state: &AppState, org: Uuid) -> std::result::Result<(), brigalow_store::Error> {
    let Some(service) = &state.intake else {
        return Ok(());
    };
    let tenant = state.store.whole(org, Why::Checking);
    let working = service.working();
    tenant.keep_intakes(&working).await?;
    for (record, folder) in tenant.take_over(&working).await? {
        let (id, state) = (record.id, state.clone());
        let working = service.start(id);
        tracing::info!(%id, "a server stopped while checking this file, so its checks are starting again");
        tokio::spawn(async move {
            let _working = working;
            if let Err(why) = process(&state, record, folder).await {
                tracing::warn!(%id, %why, "script intake interrupted");
            }
        });
    }
    Ok(())
}
/// Hands over whatever this server has in hand, so the next one can start on it straight away.
pub async fn let_go(state: &AppState) {
    let Some(service) = &state.intake else { return };
    let working = service.working();
    // Nothing new starts here from now on.
    service.slots.close();
    service.folder_slots.close();
    service.program_turn.close();
    service.windows.close();
    let orgs: std::collections::BTreeSet<_> = service.bindings.iter().map(|b| b.org).collect();
    for org in orgs {
        let tenant = state.store.whole(org, Why::Checking);
        if tenant.let_go(&working).await.is_err() {
            tracing::warn!(
                "files being checked weren't handed over; they'll be picked up in two minutes"
            );
        }
    }
}
/// Deletes sandboxes that a server left behind when it stopped.
pub async fn sweep(state: &AppState) {
    let Some(service) = &state.intake else { return };
    let scanner = service.scanner.clone();
    let swept = tokio::task::spawn_blocking(move || scanner.sweep()).await;
    match swept {
        Ok(Ok(0)) => {}
        Ok(Ok(n)) => tracing::info!(n, "deleted sandboxes left behind by a restart"),
        _ => tracing::warn!("couldn't look for sandboxes left behind; will try again"),
    }
}
/// This version, with the rules that the sandbox says it has.
pub(crate) fn by_this(rules: Option<intake::Rules>) -> intake::CheckedBy {
    intake::CheckedBy {
        brigalow: crate::VERSION.into(),
        rules,
    }
}
/// For people: which version checked a file.
pub(crate) fn checked_by(by: Option<&intake::CheckedBy>) -> String {
    match by {
        None => "Not known. Brigalow keeps this since version 1.103".into(),
        Some(by) => match &by.rules {
            Some(rules) => format!("Brigalow {}, with rules {}", by.brigalow, rules.id),
            None => format!(
                "Brigalow {}. Its script sandbox didn\u{2019}t say which rules it has",
                by.brigalow
            ),
        },
    }
}
async fn process(
    state: &AppState,
    record: Intake,
    folder: bool,
) -> std::result::Result<(), brigalow_store::Error> {
    use brigalow_store::Error;
    let service = state.intake.as_ref().ok_or(Error::Invalid)?.clone();
    let tenant = state.store.whole(record.principal.org_id, Why::Checking);
    let places = places(
        intake::kind(&record.name),
        record.size,
        service.checks_at_once,
    );
    let turn = service
        .turn(intake::kind(&record.name), places, folder)
        .await
        .ok_or(Error::Invalid)?;
    // Another server may have got to it first.
    if !within(PATIENCE, tenant.begin_scan(record.id)).await? {
        return Ok(());
    }
    let stored = within(PATIENCE, tenant.intake(record.id)).await?;
    let (_, content) = stored.ok_or(Error::NotFound)?;
    let content = content.ok_or(Error::NotFound)?;
    let nonce = Uuid::new_v4();
    let choice = takes_in(state, record.principal.org_id, record.project).without_review;
    let (scanner, name, bytes) = (
        service.scanner.clone(),
        record.name.clone(),
        content.clone(),
    );
    let mut checked_by = None;
    let outcome = tokio::task::spawn_blocking(move || {
        let (mut report, rules) = scanner.scan(nonce, &name, &bytes)?;
        // Only the Windows sandbox can say what happened on Windows.
        report.windows = None;
        Ok((report, looked(&name, &bytes)?, rules))
    })
    .await
    .unwrap_or(Err("sandbox_failed"));
    let outcome = match outcome {
        Err(reason) => Err(reason),
        Ok((mut report, (more, reading), rules)) => {
            checked_by = Some(by_this(rules));
            // Only if this is about the right file. The verdict checks that again.
            if service.scanner.has_windows()
                && record.size <= WINDOWS_BYTES
                && report.sha256 == record.sha256
                && report.wants_windows(&record.name)
            {
                // It takes minutes, so others can have this turn meanwhile. Nothing else gives its turn up early, because
                // turns also limit how much is in memory.
                drop(turn);
                report.windows = on_windows(&service, &tenant, &record, &content).await?;
            }
            report
                .verdict(nonce, &record.name, &record.sha256, choice)
                .map(|verdict| (report, verdict.with(more), reading))
        }
    };
    let outcome = match outcome {
        Err(reason) => Err(reason),
        Ok((report, verdict, None)) => Ok((report, verdict)),
        Ok((report, verdict, Some(reading))) => {
            within(PATIENCE, tenant.save_reading(record.id, &reading)).await?;
            Ok((report, verdict))
        }
    };
    let outcome = match outcome {
        Err(reason) => Err(reason),
        Ok((report, verdict)) => {
            let feeds = crate::threats::of(&state.portal.threats, record.principal.org_id);
            // Not being able to check a list isn't the same as not being on it.
            let file = (record.name.clone(), content.clone());
            let checked = crate::threats::check(&feeds, &tenant, record.id, file, &report);
            let checked = within(READING, checked)
                .await
                .map_err(stop("threat_check_failed"));
            settled(checked)?.map(|(found, compared)| (report, verdict.with(found), compared))
        }
    };
    let outcome = match outcome {
        Err(reason) => Err(reason),
        Ok((report, verdict, compared)) => {
            settled(in_time(stopped_before(&tenant, &record, &content)).await)?
                .map(|found| (report, verdict.with(found), compared))
        }
    };
    // Last, because it only matters for a file that nobody would read otherwise.
    let outcome = match outcome {
        Ok((report, verdict, compared)) if verdict.route == Route::Sign => {
            settled(in_time(changes_an_approved_one(&tenant, &record)).await)?
                .map(|found| (report, verdict.with(found), compared))
        }
        other => other,
    };
    if let Err(why) = &outcome {
        // The page only says that the checks couldn't finish. Whoever runs the server needs to know which part of them.
        tracing::warn!(id = %record.id, %why, "a file's checks couldn't finish");
    }
    let done = within(PATIENCE, tenant.finish_scan(record.id, outcome, checked_by)).await?;
    let Some(verdict) = done.verdict.filter(|v| v.route != Route::Block) else {
        return Ok(());
    };
    if let Err(reason) =
        settled(in_time(submit(state, &service, &record, &verdict, &content)).await)?
    {
        within(PATIENCE, tenant.fail_intake(record.id, reason)).await?;
    }
    Ok(())
}
/// Why a file didn't get any further.
#[derive(Debug, PartialEq, Eq)]
enum Stop {
    /// It failed, and the person has to send it again.
    Failed(&'static str),
    /// The database didn't answer. Nothing is wrong with the file, so `resume` starts on it again two minutes later.
    NoAnswer,
}
impl From<&'static str> for Stop {
    fn from(reason: &'static str) -> Self {
        Self::Failed(reason)
    }
}
fn stop(reason: &'static str) -> impl Fn(brigalow_store::Error) -> Stop {
    move |error| match error {
        brigalow_store::Error::Unreachable => Stop::NoAnswer,
        _ => Stop::Failed(reason),
    }
}
/// For steps that read the whole file as well as asking the database. A server says it still has a file in hand while it
/// waits, so one that waited for ever would keep the file from everyone else.
const READING: std::time::Duration = std::time::Duration::from_secs(600);
async fn in_time<T>(
    work: impl std::future::Future<Output = std::result::Result<T, Stop>>,
) -> std::result::Result<T, Stop> {
    tokio::time::timeout(READING, work)
        .await
        .unwrap_or(Err(Stop::NoAnswer))
}
fn settled<T>(
    result: std::result::Result<T, Stop>,
) -> std::result::Result<std::result::Result<T, &'static str>, brigalow_store::Error> {
    match result {
        Ok(done) => Ok(Ok(done)),
        Err(Stop::Failed(reason)) => Ok(Err(reason)),
        Err(Stop::NoAnswer) => Err(brigalow_store::Error::Unreachable),
    }
}
/// What a script did on Windows. Nothing, if the Windows sandbox has too much to do already, or it couldn't finish. Then
/// the commands it would have tried still need a person, as they would without one. It's an error if this server is
/// stopping, so that the next one starts on the file again.
async fn on_windows(
    service: &Service,
    tenant: &brigalow_store::Whole,
    record: &Intake,
    content: &[u8],
) -> std::result::Result<Option<intake::OnWindows>, brigalow_store::Error> {
    let Ok(_place) = service.windows_line.clone().try_acquire_owned() else {
        return Ok(None);
    };
    // Only for one that has a place, so its page and the Overview never talk about a run that wasn't going to happen.
    within(PATIENCE, tenant.going_to_windows(record.id)).await?;
    let turn = service.windows.clone().acquire_owned().await;
    let _turn = turn.map_err(|_| brigalow_store::Error::Invalid)?;
    let (scanner, nonce) = (service.scanner.clone(), Uuid::new_v4());
    let (name, bytes, sha256) = (record.name.clone(), content.to_vec(), record.sha256.clone());
    let tried = tokio::task::spawn_blocking(move || {
        scanner
            .on_windows(nonce, &name, &bytes)?
            .check(nonce, &sha256)
    });
    match tried.await.unwrap_or(Err("sandbox_failed")) {
        Ok(run) => Ok(Some(run)),
        Err(why) => {
            tracing::warn!(
                why,
                "a script couldn't be tried on Windows, so a person will decide"
            );
            Ok(None)
        }
    }
}
/// Whether someone has stopped a file that's the same as this one. Brigalow doesn't sign it again, because it can't tell
/// Windows to refuse one copy and allow another.
async fn stopped_before(
    tenant: &brigalow_store::Whole,
    record: &Intake,
    content: &[u8],
) -> std::result::Result<Vec<intake::Finding>, Stop> {
    let failed = stop("stopped_check_failed");
    crate::again::fingerprint(tenant, record.id, record.name.clone(), content.to_vec())
        .await
        .map_err(&failed)?;
    let same = tenant.stopped_before(record.id).await.map_err(&failed)?;
    if same.is_some() {
        // Kept with this file for good, so nothing that was said about the other one. Its page looks that up, for people who can
        // open that one.
        return Ok(vec![intake::Finding {
            rule: "stopped-before".into(),
            severity: intake::Severity::High,
            detail: intake::STOPPED_BEFORE.into(),
            line: None,
        }]);
    }
    // Neither of these proves anything, so a person decides. They have to be told, because nothing else about the file does.
    // Whoever sent it reads these too, so they never say whose the other file was, what it was called or why it was stopped.
    // Reviewers get that beside them.
    let person = |rule: &str, detail: &str| intake::Finding {
        rule: rule.into(),
        severity: intake::Severity::Medium,
        detail: detail.into(),
        line: None,
    };
    let mut found = vec![];
    let like = like_stopped_ones(tenant, record, content).await;
    if let Some(like) = like.map_err(&failed)?.first() {
        let approved = tenant
            .approved_like_stopped(record.id)
            .await
            .map_err(&failed)?;
        // Someone who knew that it had been stopped has already said that this very file is fine.
        if approved.is_none_or(|at| at < like.at) {
            found.push(person(
                "like-a-stopped-one",
                "Has all the code of a file that someone stopped after it was signed",
            ));
        }
    }
    if tenant.replaced(record.id).await.map_err(failed)? {
        found.push(person(
            "older-version",
            "This is exactly a version that was signed before, and a newer one has been signed since. Signing this would bring the old one back",
        ));
    }
    Ok(found)
}
/// A later file with the same name from the same person, while this one waits for a reviewer.
pub(crate) struct SentAgain {
    pub id: Uuid,
    pub at: When,
    /// Nothing in it is different.
    pub same: bool,
    pub signed: Option<When>,
}
/// A script that uses a file, and that a person approved or is being asked to.
struct LoadedBy {
    id: Uuid,
    name: String,
    approved: bool,
    signed: Option<i64>,
}
/// Every script like that. A module's manifest needs no person itself, so whatever uses that uses this file too.
async fn loaded_by(
    tenant: &brigalow_store::Tenant,
    record: &Intake,
) -> std::result::Result<Vec<LoadedBy>, brigalow_store::Error> {
    if intake::kind(&record.name) != Kind::Script {
        return Ok(vec![]);
    }
    let mut names = vec![record.name.to_lowercase()];
    names.extend(
        tenant
            .manifests_naming(record.project, &record.name)
            .await?,
    );
    // The module beside a manifest has its name, and the checks don't mention that.
    names.extend(names[0].strip_suffix(".psm1").map(|n| format!("{n}.psd1")));
    let mut out: Vec<LoadedBy> = vec![];
    for name in names {
        for by in tenant.may_load(record.project, record.id, &name).await? {
            let known = out.iter().any(|o| o.id == by.intake.id);
            let (_, found) = by.intake.starts();
            if !known && (by.named || crate::needs::loads_this(&found, &name)) {
                out.push(LoadedBy {
                    id: by.intake.id,
                    approved: by.approved,
                    signed: by.signed,
                    name: by.intake.name,
                });
            }
        }
    }
    Ok(out)
}
/// Whether signing this with nobody reading it could change what an approved script does. While that script still waits for a
/// person, only a file that has already changed counts: the first ones usually come together, and the script's page says which of
/// them nobody has read.
async fn changes_an_approved_one(
    tenant: &brigalow_store::Whole,
    record: &Intake,
) -> std::result::Result<Vec<intake::Finding>, Stop> {
    let failed = stop("stopped_check_failed");
    let (known, changed) = tenant
        .known_under_its_name(record.id)
        .await
        .map_err(&failed)?;
    if known {
        return Ok(vec![]);
    }
    let by = loaded_by(tenant, record).await.map_err(&failed)?;
    if !by.iter().any(|by| by.approved || changed) {
        return Ok(vec![]);
    }
    Ok(vec![intake::Finding {
        rule: "used-by-approved".into(),
        severity: intake::Severity::Medium,
        detail: "A script that needs a person\u{2019}s approval uses a file with this name. A change here can change what that script does".into(),
        line: None,
    }])
}
/// Signed files that a waiting script may use and that nobody has ever read, by where they are.
#[derive(Default)]
pub(crate) struct NeverRead {
    pub files: Vec<(Uuid, String)>,
    /// The script, or a manifest it uses, has too many names in it to look for them all.
    pub more: bool,
}
impl NeverRead {
    /// What goes back with a decision, so it only counts for the files that the page named.
    pub fn seen(&self) -> String {
        let ids: Vec<String> = self
            .files
            .iter()
            .map(|(id, _)| id.simple().to_string())
            .collect();
        ids.join(",")
    }
    /// Whether everything here was on the page that somebody decided from.
    pub fn were_seen(&self, seen: &str) -> bool {
        let seen: HashSet<&str> = seen.split(',').collect();
        self.files
            .iter()
            .all(|(id, _)| seen.contains(id.simple().to_string().as_str()))
    }
}
/// A manifest is followed to what it brings.
pub(crate) async fn never_read(
    tenant: &brigalow_store::Tenant,
    record: &Intake,
    content: Vec<u8>,
) -> std::result::Result<NeverRead, brigalow_store::Error> {
    if intake::kind(&record.name) != Kind::Script {
        return Ok(NeverRead::default());
    }
    // A script can have millions of names in it.
    let names_in = |bytes: Vec<u8>| async move {
        let look =
            move || crate::needs::names_in(&String::from_utf8_lossy(&bytes).replace('\0', ""));
        let looked = tokio::task::spawn_blocking(look).await;
        looked.map_err(|_| brigalow_store::Error::Invalid)
    };
    let (mut names, mut all) = names_in(content).await?;
    let (_, found) = record.starts();
    names.extend(crate::needs::names(&found));
    let beside = |n: &String| Some(format!("{}.psm1", n.strip_suffix(".psd1")?));
    let beside: Vec<String> = names.iter().filter_map(beside).collect();
    names.extend(beside);
    let mut files = vec![];
    for step in 0..2 {
        let ask = Vec::from_iter(std::mem::take(&mut names));
        let new = tenant.newest_named(record.project, record.id, &ask).await?;
        all &= new.len() < 200;
        let manifests = new
            .iter()
            .filter(|f| step == 0 && f.place.to_lowercase().ends_with(".psd1"));
        for (n, file) in manifests.enumerate() {
            if n == 20 {
                all = false;
                break;
            }
            if let Some((_, Some(content))) = tenant.intake(file.id).await? {
                let (more, enough) = names_in(content).await?;
                names.extend(more);
                all &= enough;
            }
        }
        files.extend(new);
    }
    files.retain(|f| !f.read);
    files.sort_by_key(|f| (f.place.to_lowercase(), f.id));
    files.dedup_by_key(|f| f.id);
    Ok(NeverRead {
        files: files.into_iter().map(|f| (f.id, f.place)).collect(),
        more: !all,
    })
}
/// Whether a file that this script uses has been signed unread since a reviewer opened the script's page.
pub(crate) async fn new_unread(
    state: &AppState,
    p: &Principal,
    id: Uuid,
    seen: &str,
) -> Result<bool> {
    let listed = visible(state, p, id).await?;
    let tenant = state.store.acting_for(p);
    let content = match content(state, p, id).await {
        Ok(content) => content,
        Err(WebError(StatusCode::GONE)) => return Ok(false),
        Err(other) => return Err(other),
    };
    Ok(!never_read(&tenant, &listed.intake, content)
        .await?
        .were_seen(seen))
}
/// A file somebody stopped, which all the code in another one is in. `why` is for reviewers only.
pub(crate) struct Stopped {
    pub id: Uuid,
    pub name: String,
    pub why: String,
    at: i64,
    /// The file they really said that about, if this one was stopped because it's the same.
    of: Option<Uuid>,
}
impl Stopped {
    #[cfg(test)]
    pub fn sample() -> Self {
        Self {
            id: Uuid::from_u128(78),
            name: "Restart-Spooler.ps1".into(),
            why: "It restarts the spooler on every server".into(),
            at: 1_797_990_000,
            of: None,
        }
    }
    pub fn when(&self) -> When {
        When(self.at)
    }
}
/// The last one stopped comes first.
async fn like_stopped_ones(
    tenant: &brigalow_store::Whole,
    record: &Intake,
    content: &[u8],
) -> std::result::Result<Vec<Stopped>, brigalow_store::Error> {
    if intake::kind(&record.name) == Kind::Program {
        return Ok(vec![]);
    }
    let stopped = tenant.stopped_files(record.id).await?;
    if stopped.is_empty() {
        return Ok(vec![]);
    }
    let (name, content) = (record.name.clone(), content.to_vec());
    let compare = move || {
        let Some(new) = code_in(&name, &content) else {
            return vec![];
        };
        let has = |s: &brigalow_store::again::StoppedFile| {
            code_in(&s.name, &s.content).is_some_and(|old| new.has_all_of(&old))
        };
        let like = stopped.into_iter().filter(has).map(|s| Stopped {
            id: s.id,
            name: s.name,
            why: s.reason,
            at: s.at,
            of: s.copied_from,
        });
        like.collect()
    };
    // If this can't be worked out, the checks didn't finish. It's never the same as finding nothing.
    tokio::task::spawn_blocking(compare)
        .await
        .map_err(|_| brigalow_store::Error::Invalid)
}
/// The code in a script or an Office file, to compare with another's.
fn code_in(name: &str, content: &[u8]) -> Option<Code> {
    code_of(name, &artifact::source(name, content)?)
}
fn code_of(name: &str, text: &str) -> Option<Code> {
    match intake::kind(name) {
        Kind::Macros => Some(Code::of_macros(text)),
        Kind::Script => Some(Code::of_script(text)),
        Kind::Program => None,
    }
}
/// Signed files that have a file's code.
pub(crate) struct SameCode {
    pub id: Uuid,
    pub name: String,
    pub files: Vec<Uuid>,
    /// There wasn't time to look inside every one. The last signed were first.
    pub cut: bool,
    /// The lines of it they asked for, as they wrote them. All of it if that's empty.
    pub lines: String,
    /// Why those lines weren't looked for.
    pub refused: Option<&'static str>,
}
impl SameCode {
    /// Whether some of its lines can be chosen by number.
    pub fn script(&self) -> bool {
        intake::kind(&self.name) == Kind::Script
    }
}
/// It reads every signed script, so one person at a time, and not for long.
static LOOKING: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);
/// How long a page waits for that, and how long a spreadsheet does.
pub(crate) const A_LOOK: std::time::Duration = std::time::Duration::from_secs(20);
pub(crate) const A_LONG_LOOK: std::time::Duration = std::time::Duration::from_secs(110);
/// Finds every signed file with all of this one's code in it, or with nothing but some of this one's, whatever it's called.
/// If they chose some of its lines, it finds every one with those, whatever else is in it.
/// For when this one turns out to be harmful, so only for people who deal with that: it reads a lot.
pub(crate) async fn same_code(
    state: &AppState,
    p: &Principal,
    id: Uuid,
    lines: &str,
    longest: std::time::Duration,
) -> Result<SameCode> {
    let listed = visible(state, p, id).await?;
    if !p.sees_all_in(listed.intake.project) {
        return Err(WebError(StatusCode::NOT_FOUND));
    }
    let name = listed.intake.name.clone();
    let content = content(state, p, id).await?;
    let _alone = tokio::time::timeout(A_LOOK, LOOKING.acquire())
        .await
        .map_err(|_| WebError(StatusCode::TOO_MANY_REQUESTS))?;
    let (one, chosen) = (name.clone(), lines.to_string());
    let this = tokio::task::spawn_blocking(move || {
        let text = artifact::source(&one, &content)?;
        if chosen.is_empty() {
            return Some(Ok(code_of(&one, &text)?));
        }
        // An Office file's page counts each module's lines from 1, so a number would mean another line here.
        if intake::kind(&one) != Kind::Script {
            return Some(Err("office"));
        }
        let Some(some) = similar::chosen_lines(&text, &chosen) else {
            return Some(Err("unreadable"));
        };
        let code = code_of(&one, &some)?;
        // A line in the middle of a comment only looks like code on its own.
        if !code_of(&one, &text)?.carries(&code) {
            return Some(Err("ordinary"));
        }
        Some(Ok(code))
    });
    let this = match this.await.ok().flatten() {
        Some(Ok(code)) => Arc::new(code),
        Some(Err(why)) => {
            return Ok(SameCode {
                id,
                name,
                files: vec![],
                cut: false,
                lines: lines.to_string(),
                refused: Some(why),
            })
        }
        None => return Err(WebError(StatusCode::NOT_FOUND)),
    };
    let some_lines = !lines.is_empty();
    let until = tokio::time::Instant::now() + longest;
    let tenant = state.store.acting_for(p);
    let all = tenant.signed_code().await?;
    let (mut files, mut cut) = (vec![], all.len() >= brigalow_store::register::MOST_CODE);
    for some in all.chunks(200) {
        if tokio::time::Instant::now() >= until {
            cut = true;
            break;
        }
        let ids: Vec<Uuid> = some.iter().map(|(id, _)| *id).collect();
        let names: std::collections::HashMap<Uuid, String> = some.iter().cloned().collect();
        let (contents, this) = (tenant.contents(&ids).await?, this.clone());
        let found = tokio::task::spawn_blocking(move || {
            let same = |(id, content): &(Uuid, Vec<u8>)| {
                let other = names.get(id).and_then(|name| code_in(name, content))?;
                let found = if some_lines {
                    other.carries(&this)
                } else {
                    other.may_carry(&this)
                };
                found.then_some(*id)
            };
            contents.iter().filter_map(same).collect::<Vec<_>>()
        });
        files.extend(
            found
                .await
                .map_err(|_| WebError(StatusCode::INTERNAL_SERVER_ERROR))?,
        );
    }
    Ok(SameCode {
        id,
        name,
        files,
        cut,
        lines: lines.to_string(),
        refused: None,
    })
}
/// What stands out in an Office file or a program, and what to show of a program later. Nothing for a script:
/// the sandbox reads those.
type Looked = (Vec<intake::Finding>, Option<serde_json::Value>);
pub(crate) fn looked(name: &str, content: &[u8]) -> std::result::Result<Looked, &'static str> {
    match intake::kind(name) {
        Kind::Script => Ok((vec![], None)),
        Kind::Macros => {
            let listing = office::inspect(name, content).map_err(|_| "macros_unreadable")?;
            let mut found = brigalow_core::macros::review(&listing.text);
            found.extend(listing.findings);
            Ok((found, None))
        }
        Kind::Program => {
            let unreadable = "program_unreadable";
            let mut listing = program::inspect(name, content).map_err(|_| unreadable)?;
            let found = std::mem::take(&mut listing.findings);
            let kept = serde_json::to_value(listing).map_err(|_| unreadable)?;
            Ok((found, Some(kept)))
        }
    }
}
fn usable(policy: &Policy, project: Uuid, route: Route) -> bool {
    policy.purpose == Purpose::Intake
        && policy.project == project
        && (route == Route::Sign || policy.approval.is_some())
}
async fn submit(
    state: &AppState,
    service: &Service,
    record: &Intake,
    verdict: &Verdict,
    content: &[u8],
) -> std::result::Result<(), Stop> {
    let org = record.principal.org_id;
    let binding = service
        .binding(org, record.project)
        .ok_or("intake_not_configured")?;
    // The verdict already sends every macro, program and formatting file to a person. This makes sure of it.
    let route = match intake::kind(&record.name) {
        Kind::Script if !intake::is_formatting(&record.name) => verdict.route,
        _ => Route::Review,
    };
    let name = match route {
        Route::Sign => &binding.auto_policy,
        // The name decides the kind, but the file had to be one of that kind to be taken. See `artifact::check`.
        _ => binding.reviewed_under(intake::kind(&record.name)),
    };
    let tenant = state.store.whole(org, Why::Checking);
    let policy = tenant
        .policy_named(record.project, name)
        .await
        .map_err(stop("store_unavailable"))?
        .filter(|p| usable(p, record.project, route))
        .ok_or_else(|| {
            tracing::warn!(id = %record.id, policy = %name, "uploads need a signing policy with this name, and there isn't one they can use; check --policies");
            "intake_policy_invalid"
        })?;
    let keys = state.keys.as_ref().ok_or("signing_unavailable")?;
    // A pipeline's credential names one of the portal's policies. The checks choose which one
    // applies, never the caller. A credential for any other policy stays refused.
    let mut principal = record.principal.clone();
    if let Some(scope) = principal.scope.as_mut() {
        for portal in binding.named() {
            let allowed = tenant
                .policy_named(record.project, portal)
                .await
                .map_err(stop("store_unavailable"))?;
            if allowed.is_some_and(|p| p.id == scope.policy && p.project == scope.project) {
                scope.policy = policy.id;
                break;
            }
        }
    }
    let (name_for_digest, bytes_for_digest) = (record.name.clone(), content.to_vec());
    let hash = artifact::hash_for(&record.name, policy.digest);
    let work = move || artifact::digest(&name_for_digest, &bytes_for_digest, hash);
    let digest = tokio::task::spawn_blocking(work)
        .await
        .map_err(|_| "script_encoding")?
        .map_err(|_| "script_encoding")?;
    let submission = Submission {
        request_id: record.id,
        policy: policy.id,
        digest_alg: hash,
        digest,
        artifact_name: record.name.clone(),
        format: Format::Raw,
        metadata: [
            ("file_sha256".to_string(), record.sha256.clone()),
            ("scan_result".to_string(), verdict.severity.as_str().into()),
        ]
        .into(),
    };
    let lab = state.mode == crate::config::Mode::Lab || keys.backend.is_lab();
    let prepared = crate::signing::prepare(state, &principal, record.project, submission, lab);
    let request = prepared.await.map_err(stop("signing_request_failed"))?;
    if !matches!(
        request.state,
        RequestState::AwaitingApproval | RequestState::Rejected
    ) {
        let _ = crate::signing::complete(state, request).await;
    }
    Ok(())
}
/// Rebuilds the signed file from stored bytes and the recorded signature, verifying both.
/// Whether files a key signed can still be downloaded.
async fn key_is_on(tenant: &brigalow_store::Tenant, key: Uuid) -> Result<bool> {
    let key = tenant.key(key).await?;
    Ok(key.is_some_and(|k| k.state == KeyState::Active))
}
/// The same, for the key a request needs or was signed with.
pub(crate) async fn key_of(
    tenant: &brigalow_store::Tenant,
    request: Option<&brigalow_core::policy::SignRequest>,
) -> Result<bool> {
    match request.and_then(|r| r.key.as_ref()) {
        Some(key) => key_is_on(tenant, key.key.id).await,
        None => Ok(false),
    }
}
/// The key that signed (or must sign) this request's build record.
pub(crate) fn attestation_key_id(request: &brigalow_core::policy::SignRequest) -> Option<Uuid> {
    request
        .policy
        .as_ref()
        .and_then(|p| p.attestation_key)
        .or_else(|| {
            request.attestation.as_ref().and_then(|att| {
                att["signatures"][0]["keyid"]
                    .as_str()
                    .and_then(|s| Uuid::parse_str(s).ok())
            })
        })
}
/// The build record of a signed upload, if it's about the file that people download.
fn file_record(request: &brigalow_core::policy::SignRequest) -> Option<&serde_json::Value> {
    let record = request.attestation.as_ref()?;
    brigalow_crypto::attestation::is_about_a_file(record).then_some(record)
}
/// Whether the key that signed (or must sign) this request's build record is still active.
pub(crate) async fn attestation_key_on(
    tenant: &brigalow_store::Tenant,
    request: &brigalow_core::policy::SignRequest,
) -> Result<bool> {
    match attestation_key_id(request) {
        Some(id) => key_is_on(tenant, id).await,
        None => Ok(false),
    }
}
/// Why a request that's waiting for a reviewer can never be signed, if that's so.
pub(crate) async fn never_signed(
    tenant: &brigalow_store::Tenant,
    request: Option<&brigalow_core::policy::SignRequest>,
) -> Result<Option<&'static str>> {
    let key = match request.and_then(|r| r.key.as_ref()) {
        Some(key) => tenant.key(key.key.id).await?,
        None => None,
    };
    let why = match key.filter(|k| k.state == KeyState::Active) {
        None => Some("Your organisation has turned off the key it needs."),
        Some(key) if crate::manage::has_ended(&key, crate::auth::now()) => {
            Some("The signing certificate it needs has expired.")
        }
        Some(_) => None,
    };
    if why.is_some() {
        return Ok(why);
    }
    if let Some(id) = request.and_then(|r| r.record_key()) {
        if !key_is_on(tenant, id).await? {
            return Ok(Some(
                "Your organisation has turned off the build-record key it needs.",
            ));
        }
    }
    Ok(None)
}
/// `ticket` is what a build says it's collecting this for. It's only written down, so one that's no use is left out.
pub(crate) async fn signed(
    state: &AppState,
    p: &Principal,
    id: Uuid,
    ticket: Option<&str>,
) -> Result<(String, Vec<u8>)> {
    if !p.has_a_role() {
        return Err(WebError(StatusCode::FORBIDDEN));
    }
    let listed = visible(state, p, id).await?;
    let tenant = state.store.acting_for(p);
    let request = tenant
        .sign_request(id)
        .await?
        .filter(|r| r.state == RequestState::Signed)
        .ok_or(WebError(StatusCode::CONFLICT))?;
    let key = request
        .key
        .ok_or(WebError(StatusCode::INTERNAL_SERVER_ERROR))?;
    // Stop handing out signatures as soon as a custodian disables the key.
    if !key_is_on(&tenant, key.key.id).await? {
        return Err(WebError(StatusCode::CONFLICT));
    }
    // Nor once a threat list names it, a newer check finds something harmful, or a reviewer stops it.
    if listed.blocked_since {
        return Err(WebError(StatusCode::CONFLICT));
    }
    let output = request
        .output
        .ok_or(WebError(StatusCode::INTERNAL_SERVER_ERROR))?;
    let content = content(state, p, id).await?;
    let name = listed.intake.name.clone();
    let bytes = tokio::task::spawn_blocking(move || {
        let timestamp = request.timestamp.as_deref();
        let hash = request.submission.digest_alg;
        artifact::embed(&name, &content, &key.chain, &output, timestamp, hash)
    })
    .await
    .ok()
    .and_then(|signed| signed.ok())
    .ok_or(WebError(StatusCode::INTERNAL_SERVER_ERROR))?;
    let mut details = serde_json::json!({"signed_sha256":format!("{:x}", Sha256::digest(&bytes))});
    // A build collects a copy that's already signed without sending anything, so this is all that says which run has it.
    if let Some(run) = p.claims.get("run_id").filter(|_| !p.human) {
        details["run_id"] = run.as_str().into();
    }
    if let Some(ticket) = Said::new(ticket, None).reference {
        details["reference"] = ticket.into();
    }
    tenant
        .record(&p.actor, "script.downloaded", &id.to_string(), details)
        .await?;
    // Builds collect the same copy again and again. Someone downloading it from the site is done with ours.
    if !p.human {
        let kept = state.store.whole(p.org_id, Why::Collected);
        kept.collected(id).await?;
    }
    Ok((listed.intake.name, bytes))
}
async fn attestation(state: &AppState, p: &Principal, id: Uuid) -> Result<(String, Vec<u8>)> {
    if !p.has_a_role() {
        return Err(WebError(StatusCode::FORBIDDEN));
    }
    let listed = visible(state, p, id).await?;
    let tenant = state.store.acting_for(p);
    let request = tenant
        .sign_request(id)
        .await?
        .filter(|r| r.state == RequestState::Signed)
        .ok_or(WebError(StatusCode::CONFLICT))?;
    let key = request
        .key
        .as_ref()
        .ok_or(WebError(StatusCode::INTERNAL_SERVER_ERROR))?;
    if !key_is_on(&tenant, key.key.id).await? {
        return Err(WebError(StatusCode::CONFLICT));
    }
    if listed.blocked_since {
        return Err(WebError(StatusCode::CONFLICT));
    }
    let envelope = file_record(&request).ok_or(WebError(StatusCode::NOT_FOUND))?;
    if !attestation_key_on(&tenant, &request).await? {
        return Err(WebError(StatusCode::CONFLICT));
    }
    if listed.deleted_at.is_some() {
        return Err(WebError(StatusCode::GONE));
    }
    let bytes =
        serde_json::to_vec(envelope).map_err(|_| WebError(StatusCode::INTERNAL_SERVER_ERROR))?;
    Ok((format!("{}.dsse.json", listed.intake.name), bytes))
}
pub(crate) fn attachment((name, bytes): (String, Vec<u8>)) -> Response {
    attachment_as((name, bytes), "application/octet-stream")
}
fn json_attachment((name, bytes): (String, Vec<u8>)) -> Response {
    attachment_as((name, bytes), "application/json")
}
fn attachment_as((name, bytes): (String, Vec<u8>), content_type: &'static str) -> Response {
    let encoded: String = name
        .bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_') {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect();
    (
        [
            (header::CONTENT_TYPE, content_type.to_string()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename*=UTF-8''{encoded}"),
            ),
        ],
        bytes,
    )
        .into_response()
}

pub(crate) struct Row {
    pub id: Uuid,
    pub name: String,
    pub when: When,
    pub who: String,
    pub status: Status,
    /// Why it has that status, in a few words.
    pub note: String,
    /// When that was settled.
    pub at: Option<When>,
}
impl Row {
    pub(crate) fn new(listed: &Listed, p: &Principal, now: i64, people: &People) -> Self {
        Self {
            id: listed.intake.id,
            name: listed.intake.name.clone(),
            when: When(listed.created_at),
            who: people.short(&listed.intake.principal.actor),
            status: status(listed),
            note: match listed.deleted_at {
                _ if listed.blocked_since => "Don\u{2019}t use it. Open it to see why".into(),
                // Otherwise people would open it to download something that isn't there.
                Some(_) if outcome::state(listed) == "signed" => {
                    "The signed copy is no longer kept here".into()
                }
                _ => outcome::note(listed, p, now, people),
            },
            at: outcome::settled_at(listed),
        }
    }
}
/// Everyone whose name these scripts may need: uploaders, reviewers and whoever decided.
pub(crate) fn involved(listed: &Listed) -> Vec<&str> {
    let mut actors = vec![listed.intake.principal.actor.as_str()];
    if let Some(request) = &listed.request {
        if let Some(approval) = &request.approval {
            actors.extend(approval.rule.approvers.iter().map(String::as_str));
        }
        actors.extend(request.decisions.iter().map(|d| d.actor.as_str()));
    }
    actors
}
async fn people_in(state: &AppState, p: &Principal, listed: &[Listed]) -> Result<People> {
    let actors = listed.iter().flat_map(involved);
    let people = People::load(&state.store.acting_for(p), &p.actor, actors).await?;
    Ok(people.with(crate::people::Services::of(state, p.org_id)))
}
/// The newest uploads, for the overview.
pub(crate) struct Summary {
    pub all: bool,
    pub recent: Vec<Row>,
}
pub(crate) async fn summary(state: &AppState, p: &Principal) -> Result<Summary> {
    let all = p.sees_others();
    let mut listed = state
        .store
        .acting_for(p)
        .intakes(whose(p), None, None)
        .await?;
    crate::again::mark(state, p.org_id, listed.iter_mut()).await?;
    listed.truncate(5);
    why_each_was_stopped(state, p, listed.iter_mut()).await?;
    let people = people_in(state, p, &listed).await?;
    Ok(Summary {
        all,
        recent: listed
            .iter()
            .map(|l| Row::new(l, p, crate::auth::now(), &people))
            .collect(),
    })
}
#[derive(Clone, Copy)]
pub(crate) struct Status {
    pub label: &'static str,
    pub tone: &'static str,
    pub busy: bool,
}
/// For a signed file that nobody should use any more.
pub(crate) const NOW_BLOCKED: Status = Status {
    label: "Now blocked",
    tone: "bad",
    busy: false,
};
fn status(listed: &Listed) -> Status {
    if listed.blocked_since {
        return NOW_BLOCKED;
    }
    let (label, tone, busy) = match outcome::state(listed) {
        "scanning" => ("Checking", "", true),
        "signing" | "gating" => ("Signing", "", true),
        "awaiting_approval" => ("Needs review", "warn", false),
        "signed" => ("Signed", "ok", false),
        "blocked" => ("Blocked", "bad", false),
        "rejected" => ("Rejected", "bad", false),
        "withdrawn" => ("Withdrawn", "", false),
        "expired" => ("Not reviewed", "bad", false),
        _ => ("Couldn\u{2019}t finish", "bad", false),
    };
    Status { label, tone, busy }
}
/// Which uploads the list shows.
#[derive(Clone, Copy, Default, PartialEq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Show {
    #[default]
    All,
    Review,
    Busy,
    Signed,
    Stopped,
}
impl Show {
    pub(crate) const EVERY: [(Self, &'static str, &'static str); 5] = [
        (Self::All, "all", "All"),
        (Self::Review, "review", "Needs review"),
        (Self::Busy, "busy", "In progress"),
        (Self::Signed, "signed", "Signed"),
        (Self::Stopped, "stopped", "Not signed"),
    ];
    /// What to ask the database for.
    fn group(self) -> Option<Group> {
        match self {
            Self::All => None,
            Self::Review => Some(Group::Review),
            Self::Busy => Some(Group::Busy),
            Self::Signed => Some(Group::Signed),
            Self::Stopped => Some(Group::Stopped),
        }
    }
    pub(crate) fn includes(self, status: &Status) -> bool {
        match self {
            Self::All => true,
            Self::Review => status.tone == "warn",
            Self::Busy => status.busy,
            // It was signed, so that's still where people look for it.
            Self::Signed => status.tone == "ok" || status.label == NOW_BLOCKED.label,
            Self::Stopped => status.tone == "bad" && status.label != NOW_BLOCKED.label,
        }
    }
}
#[derive(Default, Deserialize)]
struct ListQuery {
    #[serde(default)]
    show: Show,
    #[serde(default)]
    q: String,
    /// Scripts just uploaded together that have Mac or Linux line endings.
    #[serde(default)]
    endings: String,
}
pub(crate) struct Filter {
    pub name: &'static str,
    pub label: &'static str,
    pub count: usize,
    pub current: bool,
}
/// Every group, with how many are in it, so nobody clicks into an empty one.
fn filters(sizes: &[(Group, i64)], show: Show) -> Vec<Filter> {
    let size = |group: Option<Group>| match group {
        Some(group) => sizes.iter().find(|(g, _)| *g == group).map_or(0, |g| g.1),
        None => sizes.iter().map(|g| g.1).sum(),
    };
    Show::EVERY
        .into_iter()
        .map(|(group, name, label)| Filter {
            name,
            label,
            count: usize::try_from(size(group.group())).unwrap_or(0),
            current: group == show,
        })
        .collect()
}
/// The same, from rows that are already here.
#[cfg(test)]
pub(crate) fn filter(mut rows: Vec<Row>, show: Show) -> (Vec<Row>, Vec<Filter>) {
    let sizes: Vec<_> = Show::EVERY
        .into_iter()
        .filter_map(|(show, ..)| {
            let size = rows.iter().filter(|r| show.includes(&r.status)).count();
            Some((show.group()?, size as i64))
        })
        .collect();
    rows.retain(|r| show.includes(&r.status));
    (rows, filters(&sizes, show))
}
#[derive(Template)]
#[template(path = "scripts.html")]
pub(crate) struct ListTemplate {
    pub shell: web::Shell,
    pub can_upload: bool,
    /// A warning, if a key that uploads need can't sign.
    pub no_key: Option<NoKey>,
    pub all: bool,
    /// There are more than it shows.
    pub latest_only: bool,
    pub projects: Vec<(Uuid, String)>,
    pub filters: Vec<Filter>,
    pub show: &'static str,
    pub search: String,
    /// What this person can upload, besides scripts.
    pub takes: Takes,
    /// What the file chooser offers.
    pub accept: String,
    /// File types this person may upload, if an administrator has limited them.
    pub only: Option<Vec<String>>,
    pub rows: Vec<Row>,
    pub errors: Vec<(String, String)>,
    /// What they typed about the files that weren't taken, so that they don't have to type it again.
    pub said: Said,
    pub accepted: usize,
    /// The names of scripts this person just uploaded that have Mac or Linux line endings.
    pub endings: Vec<String>,
    pub busy: bool,
    pub max_files: usize,
}
/// What to offer someone, and every file ending that means.
pub(crate) fn choices(on: Takes, only: Option<&[String]>) -> (Takes, String) {
    let allowed = |kind: &str| only.is_none_or(|types| types.iter().any(|t| t == kind));
    let takes = Takes {
        macros: on.macros && allowed(intake::MACROS),
        programs: on.programs && allowed(intake::PROGRAMS),
        without_review: on.without_review,
    };
    let mut endings: Vec<&str> = intake::FILE_TYPES
        .into_iter()
        .filter(|t| ![intake::MACROS, intake::PROGRAMS].contains(t) && allowed(t))
        .collect();
    if takes.macros {
        endings.extend(intake::MACRO_ENDINGS);
    }
    if takes.programs {
        endings.extend(intake::PROGRAM_ENDINGS);
    }
    let endings: Vec<_> = endings.into_iter().map(|e| format!(".{e}")).collect();
    (takes, endings.join(","))
}
async fn render_list(
    state: &AppState,
    org: Uuid,
    session: &brigalow_store::identity::Credential,
    (show, search): (Show, &str),
    (errors, said, accepted): (Vec<(String, String)>, Said, usize),
    endings: &[Uuid],
) -> Result<Html<String>> {
    let p = &session.principal;
    if !p.has_a_role() {
        return Err(WebError(StatusCode::FORBIDDEN));
    }
    let tenant = state.store.acting_for(p);
    let projects = projects(state, p).await?;
    let all = p.sees_others();
    let whose = whose(p);
    let wanted = (!search.is_empty()).then_some(search);
    let mut listed = tenant.intakes(whose, wanted, show.group()).await?;
    let sizes = tenant.group_sizes(whose, wanted).await?;
    crate::again::mark(state, org, listed.iter_mut()).await?;
    why_each_was_stopped(state, p, listed.iter_mut()).await?;
    let people = people_in(state, p, &listed).await?;
    let now = crate::auth::now();
    // The address only says which uploads to name. It can't name someone else's, or anything that isn't a script.
    let named = listed.iter().map(|l| &l.intake).filter(|i| {
        endings.contains(&i.id)
            && i.principal.actor == p.actor
            && intake::kind(&i.name) == Kind::Script
    });
    let endings = named.map(|i| i.name.clone()).collect();
    let rows: Vec<Row> = listed
        .iter()
        .map(|l| Row::new(l, p, now, &people))
        .collect();
    let busy = sizes.iter().any(|(g, n)| *g == Group::Busy && *n > 0);
    let filters = filters(&sizes, show);
    let only = tenant.access(&p.actor).await?.file_types;
    let (takes, accept) = choices(takes_for(state, p), only.as_deref());
    let can_upload = p.allows_somewhere(Action::Submit) && !projects.is_empty();
    let no_key = match can_upload {
        true => no_key(state, p, None).await?,
        false => None,
    };
    Ok(Html(
        ListTemplate {
            shell: web::Shell::load(state, org, session, "scripts").await?,
            can_upload,
            no_key,
            all,
            latest_only: listed.len() == 100,
            projects,
            show: filters.iter().find(|f| f.current).map_or("all", |f| f.name),
            filters,
            search: search.into(),
            takes,
            accept,
            only,
            busy,
            rows,
            errors,
            said,
            accepted,
            endings,
            max_files: MAX_FILES,
        }
        .render()
        .map_err(|_| WebError(StatusCode::INTERNAL_SERVER_ERROR))?,
    ))
}
async fn list(
    State(state): State<AppState>,
    Path(org): Path<Uuid>,
    Query(query): Query<ListQuery>,
    headers: HeaderMap,
) -> Result<Html<String>> {
    service(&state)?;
    let session = web::session(&state, &headers, org).await?;
    let search = crate::register::searched(&query.q);
    let endings: Vec<Uuid> = query
        .endings
        .split(',')
        .take(MAX_FILES)
        .filter_map(|id| id.parse().ok())
        .collect();
    let shown = (query.show, search.as_str());
    render_list(
        &state,
        org,
        &session,
        shown,
        (vec![], Said::default(), 0),
        &endings,
    )
    .await
}
/// Reads a bounded UTF-8 text field so a forged multipart request cannot buffer megabytes before CSRF checks.
async fn field_text(mut field: axum::extract::multipart::Field<'_>, max: usize) -> Result<String> {
    let mut bytes = Vec::new();
    while let Some(chunk) = field.chunk().await.map_err(|e| WebError(e.status()))? {
        if bytes.len().saturating_add(chunk.len()) > max {
            return Err(WebError(StatusCode::PAYLOAD_TOO_LARGE));
        }
        bytes.extend_from_slice(&chunk);
    }
    String::from_utf8(bytes).map_err(|_| WebError(StatusCode::BAD_REQUEST))
}
/// Reads a file field up to `limit + 1` bytes, draining any excess without allocating it in memory.
async fn field_bytes(
    mut field: axum::extract::multipart::Field<'_>,
    limit: usize,
) -> Result<Vec<u8>> {
    let cap = limit.saturating_add(1);
    let mut bytes = Vec::new();
    while let Some(chunk) = field.chunk().await.map_err(|e| WebError(e.status()))? {
        if bytes.len() < cap {
            let take = (cap - bytes.len()).min(chunk.len());
            bytes.extend_from_slice(&chunk[..take]);
        }
    }
    Ok(bytes)
}
async fn upload_form(
    State(state): State<AppState>,
    Path(org): Path<Uuid>,
    headers: HeaderMap,
    mut form: Multipart,
) -> Result<Response> {
    let bad = |e: axum::extract::multipart::MultipartError| WebError(e.status());
    service(&state)?;
    web::check_origin(&state, &headers)?;
    let session = web::session(&state, &headers, org).await?;
    if !session.principal.allows_somewhere(Action::Submit) {
        return Err(WebError(StatusCode::FORBIDDEN));
    }
    let _turn = turn(&state).await?;
    let (mut csrf, mut project, mut files, mut too_many) = (None, None, vec![], false);
    let (mut reference, mut origin) = (None, None);
    while let Some(field) = form.next_field().await.map_err(bad)? {
        match field.name() {
            Some("csrf") if csrf.is_none() => csrf = Some(field_text(field, 512).await?),
            Some("project") if project.is_none() => {
                project = field_text(field, 128).await?.parse::<Uuid>().ok();
            }
            Some("reference") if reference.is_none() => {
                reference = Some(field_text(field, 4096).await?);
            }
            Some("origin") if origin.is_none() => origin = Some(field_text(field, 4096).await?),
            Some("file") => {
                // The token precedes the files, so nothing is buffered for a forged request.
                web::csrf(&session, csrf.as_deref())?;
                let name = field.file_name().unwrap_or_default().to_string();
                let limit = intake::most_bytes(&name);
                let content = field_bytes(field, limit).await?;
                if name.is_empty() && content.is_empty() {
                    continue;
                }
                if files.len() >= MAX_FILES {
                    too_many = true;
                    break;
                }
                files.push((name, content));
            }
            _ => return Err(WebError(StatusCode::BAD_REQUEST)),
        }
    }
    web::csrf(&session, csrf.as_deref())?;
    let project = project
        .filter(|p| service(&state).is_ok_and(|s| s.binding(org, *p).is_some()))
        .filter(|project| session.principal.allows_in(Action::Submit, *project))
        .ok_or(WebError(StatusCode::NOT_FOUND))?;
    let mut errors = vec![];
    if too_many {
        files.clear();
        errors.push((
            format!("More than {MAX_FILES} files"),
            "Upload them in smaller groups.".into(),
        ));
    } else if files.is_empty() {
        errors.push(("No file chosen".into(), "Choose at least one file.".into()));
    }
    let said = Said::new(reference.as_deref(), origin.as_deref());
    let (count, mut last, mut accepted, mut endings) = (files.len(), None, 0, vec![]);
    for (name, content) in files {
        match accept(
            &state,
            &session.principal,
            project,
            &name,
            said.clone(),
            content,
            None,
        )
        .await
        {
            Ok(Accepted { id, unix }) => {
                last = Some(id);
                accepted += 1;
                endings.extend(unix.then_some(id));
            }
            Err(refused) => errors.push((name, refused.message())),
        }
    }
    if !errors.is_empty() {
        let (shown, uploaded) = ((Show::All, ""), (errors, said, accepted));
        let page = render_list(&state, org, &session, shown, uploaded, &endings).await?;
        return Ok((StatusCode::UNPROCESSABLE_ENTITY, page).into_response());
    }
    let target = match last {
        // Its own page says so.
        Some(id) if count == 1 => format!("/orgs/{org}/scripts/{id}"),
        _ if endings.is_empty() => format!("/orgs/{org}/scripts"),
        _ => {
            let ids: Vec<String> = endings.iter().map(Uuid::to_string).collect();
            format!("/orgs/{org}/scripts?endings={}", ids.join(","))
        }
    };
    Ok(Redirect::to(&target).into_response())
}
pub(crate) struct Reason {
    pub level: &'static str,
    pub tone: &'static str,
    pub detail: String,
    /// "Line 6", or "ThisWorkbook, line 2" in an Office file.
    pub place: Option<String>,
    /// Where that is, which can be on another page of a long script.
    pub href: String,
    /// Related ATT&CK techniques: what to call each one, and where to read about it.
    pub techniques: Vec<(String, String)>,
    /// The last version that was signed didn't have it.
    pub fresh: bool,
}
#[derive(Template)]
#[template(path = "script.html")]
pub(crate) struct PageTemplate {
    pub shell: web::Shell,
    pub id: Uuid,
    pub name: String,
    pub who: String,
    pub sha256: String,
    pub size: usize,
    pub status: Status,
    /// What `now_says` does, while it waits for a reviewer.
    pub waiting: Option<String>,
    pub outcome: Outcome,
    pub steps: [Step; 4],
    /// The file has gone, but not what's known about it.
    pub deleted: Option<When>,
    /// A threat list has named this script since it was signed.
    pub listed_since: Option<ListedSince>,
    /// Something found since it was signed.
    pub news: Option<News>,
    /// It's signed or waiting to be, and this person can say nobody should use it.
    pub can_stop: bool,
    /// It's approved, and waits for a service that's away.
    pub waits: bool,
    /// It's signed, and this person can see who downloaded it.
    pub downloads: bool,
    /// Whether to offer a list of every signed file with this one's code.
    pub same_code: bool,
    /// Only for administrators and auditors. Whoever uploaded it may be the one being investigated.
    pub hold: Option<crate::retention::HoldRow>,
    pub can_hold: bool,
    /// The folder it came from, if it came with one.
    pub folder: Option<Source>,
    /// The next file from there that's waiting for this person.
    pub next: Option<Uuid>,
    pub indicators: Option<crate::threats::Indicators>,
    /// What it did on Windows, if it was tried there.
    pub windows: Option<intake::OnWindows>,
    pub kind: Kind,
    /// "script", "installer" and so on, or "file" for an Office file with macros.
    pub noun: &'static str,
    /// What someone deciding on it is asked about.
    pub what: &'static str,
    /// Where the uploader says a program came from.
    pub origin: Option<String>,
    /// What a program says about itself.
    pub facts: Vec<(String, String)>,
    /// The macros in an Office file, or what can be read in a program. Empty for a script.
    pub modules: Vec<ModuleRow>,
    /// Parts of an Office file with no code, in a few words.
    pub empty: Option<String>,
    pub libraries: String,
    pub has_techniques: bool,
    pub can_download: bool,
    /// This signed file has a signed build record (DSSE provenance).
    pub has_attestation: bool,
    /// The key that signed the build record: `(id, short_id, can_open_key_page)`.
    pub attestation_key: Option<(Uuid, String, bool)>,
    pub can_decide: bool,
    /// The key it needs can't sign, so approving it is no use.
    pub key_off: bool,
    /// They approved it before, and that no longer counts.
    pub asked_again: bool,
    /// Whoever wrote it could be the person deciding. Brigalow knows only which build sent it.
    pub from_a_build: bool,
    /// Which build that was. Only from what its build system signed.
    pub build: Option<crate::builds::Shown>,
    /// If it came through an API token, whoever made that. Anyone who has the token can send files with it.
    pub token_by: Option<String>,
    /// Another reviewer who has it open, and since when.
    pub opened_by: Option<(String, When)>,
    /// Scripts that a person has to approve and that use a file with this name: when each was signed, and whether it's approved.
    pub loaded_by: Vec<(Uuid, String, Option<When>, bool)>,
    /// Signed files with the names of those that this one loads, which nobody has ever read.
    pub never_read: NeverRead,
    /// The same file from somebody else: its ID, who sent it, and when it was signed, if it has been.
    pub twin: Option<(Uuid, String, Option<When>)>,
    /// They've approved it, it still counts, and they can still reject it.
    pub changed_mind: bool,
    /// They sent it, and it's still waiting.
    pub can_withdraw: bool,
    /// They rejected it, and can say that was a mistake.
    pub can_take_back: bool,
    /// Why it shouldn't be rolled out yet, if it loads a file from its folder that isn't signed.
    pub need: Option<(bool, String)>,
    /// What's signed without a person now, if that's different.
    pub rules_now: Option<&'static str>,
    /// Approvers who'd only just been given the role, or soon lost it.
    pub short_lived: Vec<String>,
    /// The policy it was signed under, how many had to approve it, and what was signed without a person at the time. Only for
    /// people who can see everybody's files.
    pub rules: Option<(String, String, Option<&'static str>)>,
    /// Why whoever rejected it says that was a mistake.
    pub why_mistaken: Option<String>,
    /// The uploader can fix this by uploading again.
    pub can_retry: bool,
    /// It has Mac or Linux line endings, and this person may save the signed copy or fix the original.
    pub unix_line_ends: bool,
    /// They uploaded it, so they can fix it.
    pub mine: bool,
    /// Known malware is never handed out.
    pub can_fetch: bool,
    /// This person has already decided on it.
    pub decided: bool,
    pub reasons: Vec<Reason>,
    pub checked: bool,
    pub engine: String,
    /// Which version checked it.
    pub checked_by: String,
    /// An older check may not have kept what it starts, while something in its folder can't be rolled out.
    pub older: Option<crate::again::Older>,
    pub reference: Option<String>,
    /// The lines this page shows. A script is one section, and an Office file has one for each module.
    pub sections: Vec<Section>,
    pub pages: Vec<SourcePage>,
    /// What this page shows, when that isn't the whole script.
    pub part: Option<String>,
    /// What the code in an Office file can do, in a few plain words.
    pub words: Option<crate::macro_words::Words>,
    /// What's different since the last version that was signed, if there is one.
    pub changes: Option<Changes>,
    pub refused: Option<TurnedDown>,
    /// What the same person has sent since, while this one waits.
    pub newer: Option<SentAgain>,
    /// The same, for one that wasn't signed.
    pub sent_since: Option<(Uuid, When)>,
    /// A signed file with the same name that's newer than this one, which is signed too.
    /// The newer one, when it was signed, and whether this one was signed even later.
    pub replaced_by: Option<(Uuid, When, bool)>,
    /// Once this one shouldn't be used: how many other files with its name are signed and still can be.
    pub others: usize,
    /// For a reviewer: the stopped file that has the same code as this one.
    pub like: Option<Stopped>,
    /// There's one like that, and the person looking can't open it.
    pub like_elsewhere: bool,
    /// Who looks after it, once it's signed.
    pub care: Option<Box<crate::owners::View>>,
}
pub(crate) struct ModuleRow {
    pub name: String,
    pub kind: String,
    pub lines: usize,
    /// Where to read it. `None` if there's nothing to read.
    pub href: Option<String>,
}
#[derive(Default)]
pub(crate) struct Section {
    pub name: Option<String>,
    pub about: String,
    /// The line links to this section use, if the section starts on this page.
    pub anchor: Option<usize>,
    /// The number of its first line.
    pub start: usize,
    pub lines: Vec<CodeLine>,
}
pub(crate) struct CodeLine {
    /// Its place in everything there is to read, which is what links use.
    pub id: usize,
    pub text: String,
    /// Set for a line that Office's editor doesn't count, with the number to carry on from.
    pub unnumbered: Option<usize>,
}
/// Where one line of an Office file's listing belongs.
#[derive(Clone, Copy, PartialEq)]
enum Spot {
    /// Brigalow's own headings and gaps, which aren't part of the code.
    Between,
    Code {
        module: usize,
        number: usize,
    },
    /// A setting Office's editor hides, so its own line numbers skip it.
    Hidden {
        module: usize,
        after: usize,
    },
    Form {
        module: usize,
    },
}
/// One part of an upload with a name of its own, such as a macro module or an installer's settings.
pub(crate) struct Block {
    pub name: String,
    /// What it is, such as "Module" or "Registry".
    pub kind: String,
    /// The line its heading is on.
    pub line: usize,
    pub lines: usize,
    /// For a form with text of its own, the line that introduces it.
    pub form: Option<usize>,
}
/// What there is to read in an upload.
#[derive(Default)]
pub(crate) struct Reading {
    pub text: String,
    pub modules: Vec<Block>,
    pub facts: Vec<(String, String)>,
    libraries: Vec<String>,
    /// One for each line. Empty for a script, where every line is code.
    spots: Vec<Spot>,
    /// What the code in an Office file can do.
    pub summary: Option<Arc<summary::Summary>>,
}
impl Reading {
    /// Slow for a large Office file, so never call it on an async thread.
    pub(crate) fn of(name: &str, content: &[u8]) -> Self {
        match intake::kind(name) {
            Kind::Script => {
                return Self {
                    text: artifact::source(name, content).unwrap_or_default(),
                    ..Default::default()
                }
            }
            Kind::Program => {
                return program::inspect(name, content)
                    .map(Self::program)
                    .unwrap_or_default()
            }
            Kind::Macros => {}
        }
        let Ok(listing) = office::inspect(name, content) else {
            return Self::default();
        };
        let mut spots = vec![Spot::Between; listing.text.lines().count()];
        for (at, m) in listing.modules.iter().enumerate() {
            // The line before the next heading is always a gap, and so is the one before a form's text.
            let next = listing.modules.get(at + 1);
            let end = next.map_or(spots.len(), |n| n.line.saturating_sub(2));
            let code = m.form.map_or(end, |f| f.saturating_sub(2));
            let mut number = 0;
            let lines = listing.text.lines().enumerate();
            for (i, line) in lines.take(code).skip(m.line).filter(|_| m.lines > 0) {
                spots[i] = if line.starts_with("Attribute ") {
                    Spot::Hidden {
                        module: at,
                        after: number,
                    }
                } else {
                    number += 1;
                    Spot::Code { module: at, number }
                };
            }
            if let Some(form) = m.form {
                spots[form..end].fill(Spot::Form { module: at });
            }
        }
        let block = |m: &office::Module| Block {
            name: m.name.clone(),
            kind: m.label(name).into(),
            line: m.line,
            lines: m.lines,
            form: m.form,
        };
        Self {
            text: listing.text,
            modules: listing.modules.iter().map(block).collect(),
            facts: vec![],
            libraries: listing.libraries,
            spots,
            summary: None,
        }
    }
    pub(crate) fn program(listing: program::Listing) -> Self {
        let mut spots = vec![Spot::Between; listing.text.lines().count()];
        for (module, p) in listing.parts.iter().enumerate() {
            let lines = spots.iter_mut().skip(p.line).take(p.lines).zip(1..);
            lines.for_each(|(s, number)| *s = Spot::Code { module, number });
        }
        let block = |p: program::Part| Block {
            name: p.name,
            kind: p.kind,
            line: p.line,
            lines: p.lines,
            form: None,
        };
        Self {
            text: listing.text,
            modules: listing.parts.into_iter().map(block).collect(),
            facts: listing.facts,
            libraries: vec![],
            spots,
            summary: None,
        }
    }
    /// Reads a file without holding anybody else up. With a fingerprint, it also says what the code in an Office file can do.
    async fn load(name: &str, content: Vec<u8>, fingerprint: Option<String>) -> Self {
        let name = name.to_string();
        let turn = match intake::kind(&name) {
            Kind::Macros => crate::macro_words::turn().await,
            _ => None,
        };
        let work = move || {
            let _turn = turn;
            let mut reading = Self::of(&name, &content);
            if let Some(sha256) = fingerprint {
                reading.summarise(&name, &sha256);
            }
            reading
        };
        tokio::task::spawn_blocking(work).await.unwrap_or_default()
    }
    /// Slow for a large file that nobody has opened yet.
    pub(crate) fn summarise(&mut self, name: &str, sha256: &str) {
        if intake::kind(name) == Kind::Macros && !self.text.is_empty() {
            let modules = self.modules.iter().map(|m| m.name.as_str());
            let all = crate::macro_words::summary((name, sha256), &self.text, modules);
            self.summary = Some(all);
        }
    }
    /// "line 6", or "ThisWorkbook, line 2" in an Office file, counted the way Office's editor does.
    pub(crate) fn place(&self, line: u32) -> String {
        let name = |module: usize| &self.modules[module].name;
        match self.spots.get(line.max(1) as usize - 1) {
            Some(Spot::Code { module, number }) => format!("{}, line {number}", name(*module)),
            Some(Spot::Hidden { module, .. }) => name(*module).clone(),
            Some(Spot::Form { module }) => format!("text in {}", name(*module)),
            _ => format!("line {line}"),
        }
    }
    /// A line's own number, counted the way `place` does. `None` for a line that hasn't got one.
    pub(crate) fn number(&self, index: usize) -> Option<usize> {
        match self.spots.get(index) {
            None => Some(index + 1),
            Some(Spot::Code { number, .. }) => Some(*number),
            Some(_) => None,
        }
    }
    /// The lines on one page, split where one module ends and the next begins.
    fn sections(&self, skipped: usize) -> Vec<Section> {
        let lines = self.text.lines().enumerate().skip(skipped).take(PAGE_LINES);
        let mut out: Vec<Section> = vec![];
        let mut last = None;
        for (i, line) in lines {
            let spot = self.spots.get(i).copied();
            let (owner, number, unnumbered) = match spot {
                None => (None, i + 1, None),
                Some(Spot::Between) => continue,
                Some(Spot::Code { module, number }) => (Some((module, false)), number, None),
                Some(Spot::Hidden { module, after }) => (Some((module, false)), after, Some(after)),
                Some(Spot::Form { module }) => (Some((module, true)), 0, Some(0)),
            };
            if last != Some(owner) {
                last = Some(owner);
                let mut section = Section {
                    start: number,
                    ..Default::default()
                };
                if let Some((module, form)) = owner {
                    let m = &self.modules[module];
                    let heading = if form { m.form.unwrap_or(1) } else { m.line };
                    // The heading is the line before, unless this page starts part way through.
                    let starts = heading == i;
                    section.anchor = starts.then_some(heading);
                    (section.name, section.about) = if form {
                        (Some(format!("Text in {}", m.name)), String::new())
                    } else {
                        (Some(m.name.clone()), m.kind.clone())
                    };
                    if !starts {
                        section.about += " (continued)";
                    }
                }
                out.push(section);
            }
            if let Some(section) = out.last_mut() {
                section.lines.push(CodeLine {
                    id: i + 1,
                    text: visible_line(line),
                    unnumbered,
                });
            }
        }
        out
    }
    /// "Sheet1, Sheet2 and 28 others", for the parts with nothing to read.
    fn empty(&self) -> Option<String> {
        let empty = self
            .modules
            .iter()
            .filter(|m| m.lines == 0 && m.form.is_none());
        let names: Vec<&str> = empty.map(|m| m.name.as_str()).collect();
        let (shown, more) = names.split_at(names.len().min(3));
        match (shown, more.len()) {
            ([], _) => None,
            ([one], 0) => Some(one.to_string()),
            ([first @ .., last], 0) => Some(format!("{} or {last}", first.join(", "))),
            (_, 1) => Some(format!("{} or 1 other part", shown.join(", "))),
            (_, n) => Some(format!("{} or {n} other parts", shown.join(", "))),
        }
    }
}
pub(crate) struct SourcePage {
    pub label: String,
    pub number: usize,
    pub current: bool,
}
#[derive(Default, Deserialize)]
struct PageQuery {
    #[serde(default)]
    page: usize,
}
/// Whether somebody can stop the file, and who looks after it. Apart from `page`, and on the heap, because that's a big function
/// already: a build for testing keeps every part of one on the stack.
fn stop_and_care<'a>(
    state: &'a AppState,
    p: &'a Principal,
    listed: &'a Listed,
    // Whether it can be used, and is the newest with its name.
    current: bool,
    page: &'a mut PageTemplate,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send + 'a>> {
    Box::pin(async move {
        let (id, from) = (listed.intake.id, &listed.intake.principal);
        // The question a reviewer is asked has its own button.
        let asked = page.news.as_ref().is_some_and(|n| n.can_stop);
        if (shown_signed(listed) || page.waits) && !asked {
            let owner = state.store.acting_for(p).owners(&[id]).await?;
            let owner = owner.get(&id).and_then(|o| o.owner.as_deref());
            let (what, maker) = (
                (listed.intake.project, page.kind),
                from.credential_owner.as_deref(),
            );
            page.can_stop =
                crate::again::may_stop(state, p, what, &from.actor, maker, owner).await?;
        }
        if outcome::state(listed) == "signed" {
            let care =
                crate::owners::view(state, p, id, (listed.intake.project, &from.actor), current)
                    .await?;
            page.care = care.map(Box::new);
        }
        Ok(())
    })
}
/// What the log says about a file that this person sees: the rules it was signed under, and why a rejection was taken back. Apart
/// from `page`, like the part above.
fn history<'a>(
    state: &'a AppState,
    p: &'a Principal,
    listed: &'a Listed,
    rules: bool,
    page: &'a mut PageTemplate,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send + 'a>> {
    Box::pin(async move {
        let (org, id) = (p.org_id, listed.intake.id);
        let (tenant, now) = (state.store.acting_for(p), crate::auth::now());
        if rules {
            // About this file's own rules and approvers, which they see here anyway.
            let log = state.store.whole(org, Why::History);
            if let Some((request, name)) = listed
                .request
                .as_ref()
                .and_then(|r| Some((r, r.policy.clone()?)))
            {
                let approvers = request.approval.iter().flat_map(|a| &a.rule.approvers);
                let people = People::load(&tenant, &p.actor, approvers.map(String::as_str)).await?;
                let people = people.with(crate::people::Services::of(state, org));
                let at = listed.checked_at.unwrap_or(listed.created_at);
                let rules = crate::settings::rules_until(&log, org, at).await?;
                let without = crate::settings::without_a_person(&rules, listed.intake.project, at);
                page.rules = Some((
                    name,
                    crate::settings::approvals_needed(request.approval.as_ref(), &people),
                    without,
                ));
                let today = [(0, crate::settings::rules(state, org))];
                let today = crate::settings::without_a_person(&today, listed.intake.project, now);
                page.rules_now = today.filter(|today| without.is_some_and(|then| then != *today));
                let approvals = crate::register::approvals(listed);
                if !approvals.is_empty() {
                    let changes = crate::settings::role_changes(&log, org).await?;
                    let who = changes
                        .iter()
                        .flat_map(|c| [c.actor.as_str(), c.by.as_str()]);
                    let people = People::load(&tenant, &p.actor, who).await?;
                    page.short_lived = crate::settings::short_lived(
                        listed.intake.project,
                        &changes,
                        &approvals,
                        &people,
                    );
                }
            }
        }
        let mistaken = |r: &brigalow_store::approvals::Progress| {
            r.failure.as_deref() == Some(brigalow_core::policy::MISTAKEN)
        };
        if listed.request.as_ref().is_some_and(mistaken) {
            let log = state.store.whole(org, Why::History);
            page.why_mistaken = log.why_mistaken(id).await?;
        }
        Ok(())
    })
}
/// The stopped file that this one has all the code of, for a reviewer. If they can't open it, they have to hear that it's there:
/// finding nothing would read as if nothing was wrong.
fn like<'a>(
    state: &'a AppState,
    p: &'a Principal,
    listed: &'a Listed,
    page: &'a mut PageTemplate,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send + 'a>> {
    Box::pin(async move {
        let Ok(bytes) = content(state, p, listed.intake.id).await else {
            return Ok(());
        };
        let all = state.store.whole(p.org_id, Why::SameBytes);
        let mut like = like_stopped_ones(&all, &listed.intake, &bytes).await?;
        if like.is_empty() {
            return Ok(());
        }
        let ids: Vec<Uuid> = like
            .iter()
            .flat_map(|s| s.of.into_iter().chain([s.id]))
            .collect();
        let seen = crate::again::can_open(state, p, &ids).await?;
        like.retain(|s| seen.contains(&s.id));
        // A copy in their own project was stopped with the other one. They may open that, and not read what was said about the other.
        let may_read = |s: &Stopped| seen.contains(&crate::again::said_about(s.id, s.of));
        let at = like.iter().position(may_read);
        page.like = (!like.is_empty()).then(|| like.swap_remove(at.unwrap_or(0)));
        if let Some(one) = page.like.as_mut().filter(|_| at.is_none()) {
            one.why = crate::again::instead(one.of);
        }
        page.like_elsewhere = page.like.is_none();
        Ok(())
    })
}
async fn page(
    State(state): State<AppState>,
    Path((org, id)): Path<(Uuid, Uuid)>,
    Query(query): Query<PageQuery>,
    headers: HeaderMap,
) -> Result<Html<String>> {
    service(&state)?;
    let session = web::session(&state, &headers, org).await?;
    let p = &session.principal;
    if !p.has_a_role() {
        return Err(WebError(StatusCode::FORBIDDEN));
    }
    let mut listed = visible(&state, p, id).await?;
    Box::pin(why_it_was_stopped(&state, p, &mut listed)).await?;
    let listed = listed;
    // Whether they see what others sent for this project.
    let staff = p.sees_all_in(listed.intake.project);
    let people = people_in(&state, p, std::slice::from_ref(&listed)).await?;
    let shell = web::Shell::load(&state, org, &session, "scripts").await?;
    let now = crate::auth::now();
    let tenant = state.store.acting_for(p);
    let name = &listed.intake.name;
    // A program was read when it was checked, so its page never needs the file.
    let reading = match intake::kind(name) {
        Kind::Program => tenant
            .reading(id)
            .await?
            .and_then(|r| serde_json::from_value(r).ok())
            .map(Reading::program)
            .unwrap_or_default(),
        _ if listed.deleted_at.is_some() => Reading::default(),
        _ => match content(&state, p, id).await {
            Ok(bytes) => {
                // What the code can do is there once the checks have said what they found in it, as in the API.
                let checked = listed.intake.verdict.is_some();
                let sha256 = checked.then(|| listed.intake.sha256.clone());
                Reading::load(name, bytes, sha256).await
            }
            Err(WebError(StatusCode::GONE)) => Reading::default(),
            Err(other) => return Err(other),
        },
    };
    let mut page = view(shell, p, now, &listed, &reading, query.page, &people);
    page.folder = tenant.sources(&[id]).await?.remove(&id);
    if let Some((build, folder)) = page.build.as_mut().zip(page.folder.as_ref()) {
        let all = crate::builds::of_folder(&tenant, folder.folder).await?;
        build.folder = all.and_then(|b| b.folder);
    }
    if outcome::lost_its_key(&listed)
        && no_key_for(
            &state,
            p,
            Some(listed.intake.project),
            Some(intake::kind(name)),
        )
        .await?
        .is_none()
    {
        let uploader = people.short(&listed.intake.principal.actor);
        page.outcome
            .has_a_new_key((!page.mine).then_some(uploader.as_str()));
        page.can_retry = page.mine;
    }
    if let Some(folder) = page.folder.as_ref().filter(|_| page.decided) {
        page.next = crate::folders::next(&state, p, folder.folder).await?;
    }
    if page.kind != Kind::Program && page.checked && page.deleted.is_none() {
        let before = crate::changes::before(&state, p, &listed, reading, query.page.max(1));
        page.remember(before.await?);
    }
    if staff && outcome::state(&listed) == "awaiting_approval" {
        if let Some((other, who, at)) = tenant.same_from_another(id).await? {
            let blocked = crate::again::blocked(&state, org, &[other]).await?;
            if blocked.is_empty() {
                let people = People::load(&tenant, &p.actor, [who.as_str()].into_iter()).await?;
                page.twin = Some((other, people.full(&who), at.map(When)));
            }
        }
    }
    if staff && outcome::state(&listed) == "awaiting_approval" {
        let by = loaded_by(&tenant, &listed.intake).await?;
        let by = by
            .into_iter()
            .take(10)
            .map(|b| (b.id, b.name, b.signed.map(When), b.approved));
        page.loaded_by = by.collect();
        if let Ok(bytes) = content(&state, p, id).await {
            page.never_read = never_read(&tenant, &listed.intake, bytes).await?;
        }
    }
    if page.can_decide {
        // Where several have to approve it, each of them has to read it anyway.
        let rule = listed.request.as_ref().and_then(|r| r.approval.as_ref());
        let alone = rule.is_some_and(|a| a.rule.required == 1);
        let other = service(&state)?.opens(id, &p.actor, now);
        if let Some((who, at)) = other.filter(|_| alone) {
            let people = People::load(&tenant, &p.actor, [who.as_str()].into_iter()).await?;
            page.opened_by = Some((people.full(&who), When(at)));
        }
    }
    // Worked out again each time, because the other one may have been stopped while this one was waiting.
    if staff && outcome::state(&listed) == "awaiting_approval" {
        like(&state, p, &listed, &mut page).await?;
    }
    if outcome::state(&listed) == "awaiting_approval" {
        // Whoever may see this one may see that one: it's from the same person, for the same project.
        // The same file sent twice only matters once one of them is signed.
        let newer = tenant.newer(id).await?;
        let newer = newer.filter(|n| !n.same || n.signed.is_some());
        page.newer = newer.map(|n| SentAgain {
            id: n.id,
            at: When(n.at),
            same: n.same,
            signed: n.signed.map(When),
        });
    }
    // Somebody who comes back by an old email would do it all again.
    let over = ["rejected", "blocked", "withdrawn", "expired", "failed"];
    if over.contains(&outcome::state(&listed)) {
        let newer = tenant.newer(id).await?.filter(|n| !n.same);
        page.sent_since = newer.map(|n| (n.id, When(n.at)));
    }
    let signed = outcome::state(&listed) == "signed";
    page.same_code = signed && staff && page.kind != Kind::Program && page.deleted.is_none();
    let feeds = crate::threats::of(&state.portal.threats, org);
    if let Some(verdict) = &listed.intake.verdict {
        let known = crate::threats::explain(&feeds, &tenant, &verdict.reasons).await?;
        page.explain(verdict, &known);
    }
    let late = crate::threats::late(&feeds, &tenant, Some(id)).await?;
    if let Some(l) = late.into_iter().next() {
        let why = l.found.finding(brigalow_core::intel::OnMatch::Block).detail;
        page.listed_since = Some(ListedSince {
            why: match l.withdrawn {
                true => format!("{}.", why.replacen(" is on the ", " was on the ", 1)),
                false => format!("{why}."),
            },
            at: When(l.found_at),
            withdrawn: l.withdrawn,
        });
        page.stop();
    }
    if signed {
        match crate::folders::need(&state, p, &listed).await? {
            Some(crate::folders::Need::Older) => {
                let one = vec![(id, listed.intake.name.clone(), listed.deleted_at.is_some())];
                let link = format!("/orgs/{org}/scripts/{id}/check-again");
                page.older = Some(
                    crate::again::Older::new(&state, p, listed.intake.project, one, link).await?,
                );
            }
            Some(crate::folders::Need::Said(certain, why)) => page.need = Some((certain, why)),
            None => {}
        }
    }
    history(&state, p, &listed, signed && staff, &mut page).await?;
    if let Some(look) = tenant.last_look(id).await? {
        page.steps[1].again = Some((When(look.at), look.finished));
    }
    if let Some(file) = tenant.found_later(Which::One(id)).await?.pop() {
        let file = crate::again::as_read_by(&state, p, file).await?;
        let by = file.read.iter().map(|(who, _)| who.as_str());
        let people = People::load(&tenant, &session.principal.actor, by).await?;
        let reviews = page.deleted.is_none()
            && crate::again::reviews(&state, &session.principal, file.project, page.kind).await?;
        page.tell(crate::again::news(
            &file,
            &session.principal,
            reviews,
            &people,
        ));
    }
    let mut current = !page.now_blocked();
    if signed {
        let mine = (!staff).then_some(p.actor.as_str());
        let on_lists = crate::again::listed(&state, org).await?;
        if let Some(v) = tenant.versions(&[id], mine, &on_lists).await?.remove(&id) {
            current &= v.current();
            if page.now_blocked() {
                page.others = v.others;
            } else {
                let signed = listed.request.as_ref().and_then(|r| r.closed_at);
                page.replaced_by = v
                    .newest
                    .map(|(id, at)| (id, When(at), signed.is_some_and(|own| own > at)));
            }
        }
    }
    stop_and_care(&state, p, &listed, current, &mut page).await?;
    if p.allows_in(Action::Audit, listed.intake.project) {
        page.downloads = outcome::state(&listed) == "signed";
        page.hold = crate::retention::holds(&tenant, &session.principal.actor, Some(id))
            .await?
            .pop();
        page.can_hold = session.principal.allows(Action::ManageIdentity) && page.deleted.is_none();
    }
    if outcome::state(&listed) == "scanning" && tenant.on_windows(id).await? {
        page.outcome.on_windows();
    }
    let waiting = outcome::state(&listed) == "awaiting_approval";
    if page.can_download || waiting {
        let request = tenant.sign_request(id).await?;
        if waiting {
            if let Some(why) = never_signed(&tenant, request.as_ref()).await? {
                page.cannot_sign(why);
            }
        } else if !key_of(&tenant, request.as_ref()).await? {
            page.key_off();
        } else if let Some(request) = request.filter(|_| page.can_download) {
            if file_record(&request).is_some() && attestation_key_on(&tenant, &request).await? {
                page.has_attestation = true;
                if let Some(key_id) = attestation_key_id(&request) {
                    let can_open = crate::manage::may_see_in(p, listed.intake.project);
                    page.attestation_key =
                        Some((key_id, crate::manage::short_id(key_id), can_open));
                }
            }
            let stamped = request.timestamp.is_some();
            if let Some(chain) = request.key.map(|k| k.chain) {
                // The certificate that made this signature, which isn't always the one the key has now.
                let certificate = brigalow_crypto::certificates::inspect_chain(&chain);
                let ends = certificate.first().map(|c| c.not_after);
                if stamped || ends.is_some() {
                    let now = crate::auth::now();
                    page.outcome.works_until(ends.filter(|_| !stamped), now);
                }
            }
        }
    }
    let ended = listed.request.as_ref().and_then(|r| r.failure.as_deref());
    if ended == Some("key_off") && outcome::state(&listed) == "failed" {
        // Two kinds of key end a request the same way. If the one that signs is still on, it was the other.
        let request = tenant.sign_request(id).await?;
        let record_key = request.as_ref().and_then(|r| r.record_key());
        if record_key.is_some() && key_of(&tenant, request.as_ref()).await? {
            page.outcome.record_key_off();
        }
    }
    // Whoever can see a hold shouldn't also read that the file is about to go.
    let held = page.hold.as_ref().is_some_and(|h| h.ends.is_none());
    if page.can_download && !held {
        // Worth knowing before it's too late to download it.
        if let Some(until) = tenant
            .retention()
            .await?
            .zip(tenant.kept_since(&[id]).await?)
            .and_then(|(r, since)| r.until(true, since))
        {
            page.outcome.kept_until(until);
        }
    }
    page.render()
        .map(Html)
        .map_err(|_| WebError(StatusCode::INTERNAL_SERVER_ERROR))
}
/// What the checks call a file that's the same as one that somebody had stopped.
const STOPPED_RULE: &str = "stopped-before";
fn was_stopped_before(listed: &Listed) -> bool {
    let mut found = listed.intake.verdict.iter().flat_map(|v| &v.reasons);
    found.any(|r| r.rule == STOPPED_RULE)
}
fn say_why_stopped(listed: &mut Listed, why: &str) {
    let verdict = listed.intake.verdict.iter_mut();
    for reason in verdict.flat_map(|v| &mut v.reasons) {
        if reason.rule == STOPPED_RULE {
            reason.detail = format!("{}. They said: {why}", intake::STOPPED_BEFORE);
        }
    }
}
/// The same as below in a list, only for administrators and auditors of the whole organisation. They may open every file, so nothing
/// has to be worked out for each one.
pub(crate) async fn why_each_was_stopped(
    state: &AppState,
    p: &Principal,
    files: impl Iterator<Item = &mut Listed>,
) -> std::result::Result<(), brigalow_store::Error> {
    if !p.allows(Action::Audit) {
        return Ok(());
    }
    let mut files: Vec<&mut Listed> = files.filter(|l| was_stopped_before(l)).collect();
    let ids: Vec<Uuid> = files.iter().map(|l| l.intake.id).collect();
    let why = state.store.whole(p.org_id, Why::SameBytes);
    let why = why.why_stopped_before(&ids).await?;
    for listed in &mut files {
        if let Some(why) = why.get(&listed.intake.id) {
            say_why_stopped(listed, why);
        }
    }
    Ok(())
}
/// Adds what somebody said when they stopped the same file, if this person can open that one. It's never kept with this file.
async fn why_it_was_stopped(state: &AppState, p: &Principal, listed: &mut Listed) -> Result<()> {
    if !was_stopped_before(listed) {
        return Ok(());
    }
    let all = state.store.whole(p.org_id, Why::SameBytes);
    let Some((other, why)) = all.stopped_before(listed.intake.id).await? else {
        return Ok(());
    };
    if !crate::again::can_open(state, p, &[other])
        .await?
        .contains(&other)
    {
        return Ok(());
    }
    say_why_stopped(listed, &why);
    Ok(())
}
/// Whether it's signed, and nothing has stopped it since.
fn shown_signed(listed: &Listed) -> bool {
    outcome::state(listed) == "signed" && !listed.blocked_since
}
impl PageTemplate {
    /// Whether the box that asks why to stop it is on the page.
    fn stops(&self) -> bool {
        self.can_stop || self.news.as_ref().is_some_and(|n| n.can_stop)
    }
    /// Whether it still changes without anybody here doing anything.
    fn changes_by_itself(&self) -> bool {
        self.status.busy || self.waiting.is_some()
    }
    /// This page, with the lines it shows.
    fn address(&self) -> String {
        let page = self.pages.iter().find(|p| p.current && p.number > 1);
        let page = page.map(|p| format!("?page={}", p.number));
        format!(
            "/orgs/{}/scripts/{}{}",
            self.shell.org,
            self.id,
            page.unwrap_or_default()
        )
    }
    /// The build in one line, for beside the decision.
    fn sent_from(&self) -> Option<&str> {
        let build = self.build.as_ref().filter(|b| !b.facts.is_empty())?;
        Some(&build.brief)
    }
    /// Shows something found since it was signed.
    fn checking_again(&self) -> bool {
        self.older.as_ref().is_some_and(|o| o.waiting > 0)
    }
    pub(crate) fn tell(&mut self, news: News) {
        if news.blocked {
            self.stop();
        } else if news.read.is_none() {
            self.outcome.no_longer_sure();
            self.steps[1].note += " at the time";
        }
        self.news = Some(news);
    }
    /// It's known to be harmful now, so nobody can download it, and what the first checks said is out of date.
    pub(crate) fn stop(&mut self) {
        self.status = NOW_BLOCKED;
        self.can_download = false;
        self.has_attestation = false;
        self.attestation_key = None;
        self.can_fetch = false;
        self.steps[1].note += " at the time";
        self.steps[3].note = "Downloads stopped".into();
        if let Some(i) = self.indicators.as_mut().filter(|i| i.tone != "bad") {
            i.tone = "";
            i.label = "Out of date";
            i.heading = "What the first checks said, before it was signed";
        }
    }
    /// The key it needs can't sign, so there's no point in anyone reading it.
    pub(crate) fn cannot_sign(&mut self, why: &'static str) {
        self.key_off = true;
        self.outcome = Outcome::cannot_sign(self.noun, self.can_decide, why);
    }
    /// The key that signed it has been turned off, so nobody can download it.
    pub(crate) fn key_off(&mut self) {
        self.status.tone = "warn";
        self.can_download = false;
        self.has_attestation = false;
        self.attestation_key = None;
        self.steps[3].note = "Downloads stopped".into();
        self.outcome.key_off(self.noun);
    }
    /// Nobody should use it, whatever the first checks said.
    fn now_blocked(&self) -> bool {
        self.listed_since.is_some() || self.news.as_ref().is_some_and(|n| n.blocked)
    }
    /// Nobody has read it, and now a reviewer should.
    fn needs_a_reviewer(&self) -> bool {
        self.news
            .as_ref()
            .is_some_and(|n| !n.blocked && n.read.is_none())
    }
    /// Where in this page, or on another, a line is.
    fn at_line(&self, line: &u32) -> String {
        let showing = self.pages.iter().find(|p| p.current);
        line_link(*line, showing.map_or(1, |p| p.number))
    }
    /// Adds what's known about earlier versions. The findings are in the same order as the verdict's.
    pub(crate) fn remember(&mut self, before: Before) {
        for (reason, fresh) in self.reasons.iter_mut().zip(before.fresh) {
            reason.fresh = fresh;
        }
        (self.changes, self.refused) = (before.changes, before.refused);
    }
    fn any_fresh(&self) -> bool {
        self.reasons.iter().any(|r| r.fresh)
    }
    /// On hold, and nobody has ended it.
    fn on_hold(&self) -> bool {
        self.hold.as_ref().is_some_and(|h| h.ends.is_none())
    }
    /// Adds what ATT&CK calls each finding. The findings are in the same order as the verdict's.
    pub(crate) fn explain(
        &mut self,
        findings: &Verdict,
        known: &[brigalow_store::intel::Technique],
    ) {
        for (reason, finding) in self.reasons.iter_mut().zip(findings.found()) {
            for id in brigalow_core::attack::techniques(finding) {
                if let Some(t) = known.iter().find(|t| t.technique == *id) {
                    self.has_techniques = true;
                    reason.techniques.push((
                        format!("{id} {}", t.name),
                        format!(
                            "https://attack.mitre.org/techniques/{}/",
                            id.replace('.', "/")
                        ),
                    ));
                }
            }
        }
    }
}
pub(crate) struct ListedSince {
    pub why: String,
    pub at: When,
    /// The list has taken it out since, and nobody has decided about that yet.
    pub withdrawn: bool,
}
pub(crate) fn view(
    shell: web::Shell,
    p: &Principal,
    now: i64,
    listed: &Listed,
    reading: &Reading,
    page: usize,
    people: &People,
) -> PageTemplate {
    let shown = outcome::state(listed);
    let source = &reading.text;
    let total = source.lines().count();
    let last_page = total.div_ceil(PAGE_LINES).max(1);
    let page = page.clamp(1, last_page);
    let skipped = (page - 1) * PAGE_LINES;
    let shown_lines = || source.lines().skip(skipped).take(PAGE_LINES);
    let kind = intake::kind(&listed.intake.name);
    let noun = outcome::noun(&listed.intake.name);
    let reasons = listed
        .intake
        .verdict
        .iter()
        .flat_map(|v| v.found())
        .map(|r| Reason {
            level: match r.severity {
                intake::Severity::High => "Stops signing",
                intake::Severity::Medium => "Caution",
                _ => "Note",
            },
            tone: match r.severity {
                intake::Severity::High => "bad",
                intake::Severity::Medium => "warn",
                _ => "",
            },
            detail: visible_line(&r.detail),
            place: r.line.map(|l| {
                let place = reading.place(l);
                match place.strip_prefix("line") {
                    Some(number) => format!("Line{number}"),
                    None => place,
                }
            }),
            href: r.line.map(|l| line_link(l, page)).unwrap_or_default(),
            techniques: vec![],
            fresh: false,
        })
        .collect();
    let outcome = outcome::script(listed, p, now, (page, reading), people);
    let mine = shell.can_upload && listed.intake.principal.actor == p.actor;
    let can_retry = outcome.again && mine;
    PageTemplate {
        can_retry,
        mine,
        // Someone deciding on it has no use for this, and neither has anyone whose script is malware.
        unix_line_ends: kind == Kind::Script
            && listed.deleted_at.is_none()
            && match status(listed).tone {
                "ok" => true,
                "bad" => can_retry,
                _ => mine,
            }
            && unix_line_ends(source),
        can_fetch: listed
            .intake
            .report
            .as_ref()
            .is_some_and(|r| r.antivirus.completed && r.antivirus.infected.is_none())
            && listed.deleted_at.is_none(),
        deleted: listed.deleted_at.map(When),
        words: (listed.intake.verdict.as_ref())
            .and_then(|_| crate::macro_words::Words::of(reading, page)),
        changes: None,
        refused: None,
        newer: None,
        sent_since: None,
        replaced_by: None,
        others: 0,
        like: None,
        care: None,
        // Withdrawing your own isn't deciding on somebody's.
        decided: listed.intake.principal.actor != p.actor
            && listed
                .request
                .as_ref()
                .is_some_and(|r| r.decisions.iter().any(|d| d.counts && d.actor == p.actor)),
        shell,
        id: listed.intake.id,
        name: listed.intake.name.clone(),
        who: people.full(&listed.intake.principal.actor),
        sha256: listed.intake.sha256.clone(),
        size: listed.intake.size,
        status: status(listed),
        waiting: (shown == "awaiting_approval").then(|| now_says(listed)),
        outcome,
        steps: outcome::steps(listed, people),
        listed_since: None,
        news: None,
        can_stop: false,
        waits: outcome::waiting_for(listed).is_some() || outcome::held_up(listed, now),
        downloads: false,
        same_code: false,
        hold: None,
        can_hold: false,
        folder: None,
        next: None,
        indicators: crate::threats::indicators(&listed.intake, reading),
        // The code goes when the file does, and so does what it ran.
        windows: listed
            .intake
            .report
            .as_ref()
            .and_then(|r| r.windows.clone())
            .filter(|_| listed.deleted_at.is_none()),
        kind,
        noun,
        what: match noun {
            "file" => "these macros",
            "installer" => "this installer",
            "library" => "this library",
            "program" => "this program",
            _ => "this script",
        },
        origin: listed.intake.origin.clone(),
        facts: reading.facts.clone(),
        modules: reading
            .modules
            .iter()
            .map(|m| ModuleRow {
                name: m.name.clone(),
                kind: m.kind.clone(),
                lines: m.lines,
                href: (m.lines > 0)
                    .then_some(m.line)
                    .or(m.form)
                    .map(|l| line_link(u32::try_from(l).unwrap_or(u32::MAX), page)),
            })
            .collect(),
        empty: reading.empty(),
        libraries: reading.libraries.join(", "),
        has_techniques: false,
        can_download: shown == "signed" && listed.deleted_at.is_none(),
        has_attestation: false,
        attestation_key: None,
        key_off: false,
        need: None,
        rules: None,
        rules_now: None,
        short_lived: vec![],
        why_mistaken: None,
        can_take_back: p.human
            && shown == "rejected"
            && listed.request.as_ref().is_some_and(|r| {
                outcome::by_a_person(r) && outcome::denial(r).is_some_and(|d| d.actor == p.actor)
            }),
        can_withdraw: shown == "awaiting_approval"
            && listed.intake.principal.actor == p.actor
            && p.human
            && listed.intake.principal.human,
        changed_mind: shown == "awaiting_approval"
            && listed
                .request
                .as_ref()
                .and_then(|r| r.approval.as_ref())
                .is_some_and(|a| a.may_change_mind(p, listed.intake.project, now)),
        from_a_build: !listed.intake.principal.human,
        build: crate::builds::Shown::of(&listed.intake.principal),
        token_by: people.token(&listed.intake.principal.actor),
        opened_by: None,
        twin: None,
        like_elsewhere: false,
        loaded_by: vec![],
        never_read: NeverRead::default(),
        asked_again: listed
            .request
            .as_ref()
            .is_some_and(|r| outcome::asked_again(r, p)),
        can_decide: shown == "awaiting_approval"
            && listed
                .request
                .as_ref()
                .and_then(|r| r.approval.as_ref())
                .is_some_and(|a| a.may_decide(p, listed.intake.project, now)),
        reasons,
        checked: listed.intake.report.is_some(),
        engine: listed
            .intake
            .report
            .as_ref()
            .map(|r| r.antivirus.engine.clone())
            .unwrap_or_default(),
        checked_by: checked_by(listed.intake.checked_by.as_ref()),
        older: None,
        reference: listed.intake.reference.clone(),
        sections: reading.sections(skipped),
        part: if last_page > 1 && kind != Kind::Script {
            Some(format!("part {page} of {last_page}"))
        } else if last_page > 1 {
            let end = (page * PAGE_LINES).min(total);
            Some(format!("lines {}\u{2013}{end} of {total}", skipped + 1))
        } else {
            shown_lines()
                .any(|l| l.chars().nth(LONGEST_LINE).is_some())
                .then(|| "part of a very long line".into())
        },
        pages: (1..=last_page)
            .filter(|_| last_page > 1)
            .map(|number| SourcePage {
                label: match kind != Kind::Script {
                    true => format!("Part {number}"),
                    false => format!(
                        "Lines {}\u{2013}{}",
                        (number - 1) * PAGE_LINES + 1,
                        (number * PAGE_LINES).min(total)
                    ),
                },
                number,
                current: number == page,
            })
            .collect(),
    }
}
/// "840 KB" or "1.9 MB", for a total nobody needs to check.
pub(crate) fn about(size: i64) -> String {
    let size = size.max(0);
    match size {
        ..1024 => format!("{size} bytes"),
        1024..1_048_576 => format!("{} KB", (size + 1023) / 1024),
        1_048_576..1_073_741_824 => format!("{:.1} MB", size as f64 / 1_048_576.0),
        _ => format!("{:.1} GB", size as f64 / 1_073_741_824.0),
    }
}
/// "840 KB (859,210 bytes)" or "1.9 MB (1,987,584 bytes)", because checking a download needs the exact number.
pub(crate) fn readable(size: usize) -> String {
    let digits = size.to_string();
    let mut exact = String::new();
    for (i, d) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            exact.push(',');
        }
        exact.push(d);
    }
    match size {
        ..1024 => format!("{size} bytes"),
        1024..1_048_576 => format!("{} KB ({exact} bytes)", size.div_ceil(1024)),
        _ => format!("{:.1} MB ({exact} bytes)", size as f64 / 1_048_576.0),
    }
}
/// A link to one line of the source, on whichever page it's on.
pub(crate) fn line_link(line: u32, showing: usize) -> String {
    let page = (line.max(1) as usize - 1) / PAGE_LINES + 1;
    if page == showing {
        format!("#L{line}")
    } else {
        format!("?page={page}#L{line}")
    }
}
/// Shows characters that can't be seen or change the order of others, which can make code read differently to how it runs.
///
/// What the checks say quotes the file too, so it goes through this as well.
pub(crate) fn visible_line(line: &str) -> String {
    let pieces = visible_pieces(&[(false, line)]).into_iter();
    pieces.map(|(_, text)| text).collect()
}
/// The same, for a line in pieces. The limit is for the whole line.
pub(crate) fn visible_pieces(pieces: &[(bool, &str)]) -> Vec<(bool, String)> {
    use std::fmt::Write as _;
    let mut count = 0usize;
    let mut before = None;
    let mut out: Vec<(bool, String)> = vec![];
    for (changed, piece) in pieces {
        let mut text = String::with_capacity(piece.len().min(LONGEST_LINE));
        let mut rest = piece.chars().peekable();
        while let Some(c) = rest.next() {
            if count < LONGEST_LINE {
                let hidden = brigalow_core::text::odd_space(c)
                    || brigalow_core::text::disguises(c)
                        && !brigalow_core::text::styles_a_symbol(before, c, rest.peek().copied());
                // PowerShell starts a new line at a carriage return, and so does the page.
                if hidden || (c.is_control() && !matches!(c, '\t' | '\r' | '\n')) {
                    let _ = write!(&mut text, "\u{27e8}U+{:04X}\u{27e9}", c as u32);
                } else {
                    text.push(c);
                }
            }
            before = Some(c);
            count += 1;
        }
        out.push((*changed, text));
    }
    if let Some(hidden) = count.checked_sub(LONGEST_LINE).filter(|&n| n > 0) {
        let more = format!(
            "\u{27e8}{hidden} more characters on this line. Download it to read them.\u{27e9}"
        );
        out.push((false, more));
    }
    out
}
/// The upload itself, for reading a long script in an editor. It's named so it can't be run by
/// accident, and known malware is never handed out. For an Office file it's only the code: opening
/// the file itself could run macros that nobody has approved.
async fn original_page(
    State(state): State<AppState>,
    Path((org, id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
) -> Result<Response> {
    service(&state)?;
    let session = web::session(&state, &headers, org).await?;
    let p = &session.principal;
    if !p.has_a_role() {
        return Err(WebError(StatusCode::FORBIDDEN));
    }
    let listed = visible(&state, p, id).await?;
    let report = listed
        .intake
        .report
        .as_ref()
        .ok_or(WebError(StatusCode::CONFLICT))?;
    if !report.antivirus.completed || report.antivirus.infected.is_some() {
        return Err(WebError(StatusCode::FORBIDDEN));
    }
    // Whatever was found, and whenever, this doesn't hand out something harmful.
    if listed.blocked_since {
        return Err(WebError(StatusCode::FORBIDDEN));
    }
    let name = &listed.intake.name;
    let content = content(&state, p, id).await?;
    state
        .store
        .acting_for(p)
        .record(
            &p.actor,
            "script.read",
            &id.to_string(),
            serde_json::json!({"sha256":listed.intake.sha256}),
        )
        .await?;
    Ok(attachment(match intake::kind(name) {
        Kind::Script => (format!("{name}.txt"), content),
        Kind::Macros => {
            let code = Reading::load(name, content, None).await.text;
            (format!("{name}.vba.txt"), code.into_bytes())
        }
        // Windows doesn't know what to do with this ending, so it can't be started by accident.
        Kind::Program => (format!("{name}.unsigned"), content),
    }))
}
async fn download_page(
    State(state): State<AppState>,
    Path((org, id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
) -> Result<Response> {
    service(&state)?;
    let session = web::session(&state, &headers, org).await?;
    signed(&state, &session.principal, id, None)
        .await
        .map(attachment)
}
async fn attestation_page(
    State(state): State<AppState>,
    Path((org, id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
) -> Result<Response> {
    service(&state)?;
    let session = web::session(&state, &headers, org).await?;
    attestation(&state, &session.principal, id)
        .await
        .map(json_attachment)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UploadQuery {
    name: String,
    /// Ticket or change number, if there is one.
    reference: Option<String>,
    /// Where a program came from.
    origin: Option<String>,
}
/// What a pipeline is told about [`unix_line_ends`]. It can act on the code, and people read the message in its log.
fn line_ends_warning() -> serde_json::Value {
    serde_json::json!({
        "code": "unix-line-endings",
        "message": "This script has Mac or Linux line endings. That won't stop it being signed. But if anyone opens the signed copy in Notepad or Visual Studio Code and saves it, the signature breaks and Windows can refuse to run it. To avoid that, give the script Windows line endings (CRLF) before you upload it.",
    })
}
async fn upload_api(
    State(state): State<AppState>,
    Path((org, project)): Path<(Uuid, Uuid)>,
    Query(query): Query<UploadQuery>,
    headers: HeaderMap,
    body: Body,
) -> Result<Response> {
    let p = caller(&state, &headers, org, Some(project), true).await?;
    if !takes_uploads(&state, org, project) || !reaches(&p, project) {
        return Err(WebError(StatusCode::NOT_FOUND));
    }
    if !p.allows_in(Action::Submit, project) {
        return Err(WebError(StatusCode::FORBIDDEN));
    }
    let _turn = turn(&state).await?;
    let content = read(body, MAX_PROGRAM_BYTES).await?;
    Ok(
        match accept(
            &state,
            &p,
            project,
            &query.name,
            Said::new(query.reference.as_deref(), query.origin.as_deref()),
            content,
            None,
        )
        .await
        {
            Ok(Accepted { id, unix }) => {
                // Always there, so a pipeline never has to ask whether this version sends it.
                let warnings: Vec<_> = unix.then(line_ends_warning).into_iter().collect();
                let answer = serde_json::json!({"id":id,"warnings":warnings,"build":crate::builds::answer(&p)});
                (StatusCode::ACCEPTED, Json(answer)).into_response()
            }
            Err(refused) => {
                // A pipeline has to tell "not this file" from "not yet". It goes on asking after "too many requests", and a
                // day is too long for that, so the daily limit isn't one of those. It has a code of its own instead.
                let code = match refused {
                    Refused::Spent(_) => Some("daily_limit"),
                    Refused::TooEarly(_) => Some("not_set_up"),
                    _ => None,
                };
                let status = match refused {
                    Refused::Because(_) | Refused::Spent(_) | Refused::TooEarly(_) => {
                        StatusCode::UNPROCESSABLE_ENTITY
                    }
                    Refused::Full => StatusCode::TOO_MANY_REQUESTS,
                    Refused::Broken | Refused::Undecided => StatusCode::SERVICE_UNAVAILABLE,
                };
                // Programs that were written before `message` read `error`.
                let why = refused.message();
                let answer = Json(serde_json::json!({"error": why, "message": why, "code": code}));
                (status, answer).into_response()
            }
        },
    )
}
/// Whether somebody may hear that this project is here. In a team, that takes a role in it.
pub(crate) fn reaches(p: &Principal, project: Uuid) -> bool {
    p.permits_scope(project, None) && (!p.only_in_projects() || p.allows_in(Action::Read, project))
}
/// A whole request, once whoever sent it is known. Nothing is kept for anyone else.
pub(crate) async fn read(body: Body, most: usize) -> Result<Vec<u8>> {
    let bytes = axum::body::to_bytes(body, most).await;
    bytes
        .map(Vec::from)
        .map_err(|_| WebError(StatusCode::PAYLOAD_TOO_LARGE))
}
/// Who is using the API, about files in this project.
pub(crate) async fn caller(
    state: &AppState,
    headers: &HeaderMap,
    org: Uuid,
    project: Option<Uuid>,
    mutating: bool,
) -> Result<Principal> {
    // Workload tokens are scoped by server-owned configuration, never by the caller.
    let binding = project.and_then(|p| state.intake.as_ref()?.binding(org, p));
    let scope = scope(state, org, binding).await?;
    web::authenticate(state, headers, org, scope.as_ref(), mutating).await
}
/// Workload tokens act within the automatic policy, chosen by server configuration.
async fn scope(state: &AppState, org: Uuid, binding: Option<&Binding>) -> Result<Option<Scope>> {
    let Some(b) = binding else { return Ok(None) };
    Ok(state
        .store
        .whole(org, Why::WhoIsAsking)
        .policy_named(b.project, &b.auto_policy)
        .await?
        .map(|p| Scope {
            project: b.project,
            policy: p.id,
        }))
}
async fn api_principal(
    state: &AppState,
    headers: &HeaderMap,
    org: Uuid,
    id: Uuid,
) -> Result<Principal> {
    let unknown = state.store.whole(org, Why::WhoIsAsking);
    let listed = unknown.intake_only(id).await?;
    let project = listed.map(|l| l.intake.project);
    let p = caller(state, headers, org, project, false).await?;
    service(state)?;
    if !p.has_a_role() {
        return Err(WebError(StatusCode::FORBIDDEN));
    }
    Ok(p)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Wanted {
    files: Vec<WantedFile>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WantedFile {
    name: String,
    sha256: String,
}
/// Which of these files the caller has already sent, so that a build doesn't send every file again each time, and nobody
/// has to approve the same version twice. It only ever answers about their own.
async fn known_api(
    State(state): State<AppState>,
    Path((org, project)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
    Json(wanted): Json<Wanted>,
) -> Result<Json<serde_json::Value>> {
    let p = caller(&state, &headers, org, Some(project), true).await?;
    if !takes_uploads(&state, org, project) || !reaches(&p, project) {
        return Err(WebError(StatusCode::NOT_FOUND));
    }
    if !p.has_a_role() {
        return Err(WebError(StatusCode::FORBIDDEN));
    }
    if wanted.files.len() > 500 {
        return Err(WebError(StatusCode::UNPROCESSABLE_ENTITY));
    }
    let (names, sha256): (Vec<_>, Vec<_>) =
        wanted.files.into_iter().map(|f| (f.name, f.sha256)).unzip();
    let tenant = state.store.acting_for(&p);
    let mut sent = tenant
        .already_sent(project, &p.actor, &names, &sha256)
        .await?;
    crate::again::mark(&state, org, sent.iter_mut()).await?;
    let files: Vec<_> = sent
        .iter()
        .map(|l| {
            serde_json::json!({
                "name": l.intake.name,
                "sha256": l.intake.sha256,
                "id": l.intake.id,
                "status": match outcome::waiting_for(l) {
                    _ if l.blocked_since => "blocked",
                    Some(_) => outcome::state_for_builds(l),
                    None => display_state(l),
                },
                "message": outcome::waiting_for(l).unwrap_or_default(),
                "waiting_for": outcome::waiting_for(l),
                "settled": true,
            })
        })
        .collect();
    Ok(Json(serde_json::json!({ "files": files })))
}
/// What the code in an Office file can do, once the checks have said what they found in it.
async fn macro_words(
    state: &AppState,
    p: &Principal,
    listed: &Listed,
) -> Result<Option<serde_json::Value>> {
    let file = &listed.intake;
    if intake::kind(&file.name) != Kind::Macros
        || file.verdict.is_none()
        || listed.deleted_at.is_some()
    {
        return Ok(None);
    }
    let known = || crate::macro_words::kept(&file.name, &file.sha256);
    if let Some(all) = known() {
        return Ok(Some(crate::macro_words::json(&all)));
    }
    // Before it's fetched, so that only a few are in memory. Somebody else may have read it while this one waited.
    let turn = crate::macro_words::turn().await;
    if let Some(all) = known() {
        return Ok(Some(crate::macro_words::json(&all)));
    }
    let bytes = match content(state, p, file.id).await {
        Ok(bytes) => bytes,
        Err(WebError(StatusCode::GONE)) => return Ok(None),
        Err(other) => return Err(other),
    };
    let (name, sha256) = (file.name.clone(), file.sha256.clone());
    let work = move || {
        let _turn = turn;
        crate::macro_words::read(&name, &sha256, &bytes)
    };
    let all = tokio::task::spawn_blocking(work).await;
    let all = all.map_err(|_| WebError(StatusCode::INTERNAL_SERVER_ERROR))?;
    Ok(all.map(|all| crate::macro_words::json(&all)))
}
async fn status_api(
    State(state): State<AppState>,
    Path((org, id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>> {
    let p = api_principal(&state, &headers, org, id).await?;
    let listed = visible(&state, &p, id).await?;
    // The checks can fail, and so can signing. A reviewer's "no" isn't a fault, and `decisions` has their reason.
    let signing = listed.request.as_ref().filter(|r| !outcome::by_a_person(r));
    let failure = listed.intake.failure.as_ref();
    let failure = failure.or(signing.and_then(|r| r.failure.as_ref()));
    // For editors and pipelines, which don't show the file's page.
    let fixes: Vec<_> = outcome::stops(&listed)
        .into_iter()
        .zip(outcome::fixes(&listed))
        .filter_map(|(r, fix)| Some(serde_json::json!({"rule":r.rule,"line":r.line,"fix":fix?})))
        .collect();
    let macros = macro_words(&state, &p, &listed).await?;
    let has_attestation = if outcome::state(&listed) == "signed"
        && !listed.blocked_since
        && listed.deleted_at.is_none()
    {
        let tenant = state.store.acting_for(&p);
        let request = tenant.sign_request(id).await?;
        let signed = request
            .as_ref()
            .filter(|r| r.state == RequestState::Signed && file_record(r).is_some());
        match signed {
            Some(r) => key_of(&tenant, Some(r)).await? && attestation_key_on(&tenant, r).await?,
            None => false,
        }
    } else {
        false
    };
    Ok(Json(serde_json::json!({
        "id": id,
        "name": listed.intake.name,
        "sha256": listed.intake.sha256,
        "reference": listed.intake.reference,
        "origin": listed.intake.origin,
        // What the build system vouches for. `origin` and `reference` are only what somebody typed.
        "build": crate::builds::answer(&listed.intake.principal),
        "has_attestation": has_attestation,
        // A pipeline that sees "signed" goes on to download it, and that would be refused.
        // "rejected" means a person said no. Anything else that stopped it is "failed", which is worth sending again.
        // So is one that was taken back, with "withdrawn" as its failure.
        "status": match outcome::state_for_builds(&listed) {
            _ if listed.blocked_since => "blocked",
            "withdrawn" => "failed",
            state => state,
        },
        "blocked_since_signed": listed.blocked_since,
        "verdict": listed.intake.verdict,
        // For an Office file whose code is still here: what it can do, in the same words as on its page.
        "macros": macros,
        "fixes": fixes,
        "report": listed.intake.report,
        "failure": failure,
        // Why an approved file isn't signed yet, if a service is away. Nobody has to approve it again.
        "waiting_for": outcome::waiting_for(&listed),
        "compared": listed.intake.compared,
        "decisions": listed.request.as_ref().map(|r| &r.decisions),
        "deleted_at": listed.deleted_at,
    })))
}
#[derive(Deserialize)]
struct CollectQuery {
    /// Ticket or change number. A build that finds every file already signed sends nothing else that has it.
    reference: Option<String>,
}
async fn download_api(
    State(state): State<AppState>,
    Path((org, id)): Path<(Uuid, Uuid)>,
    Query(query): Query<CollectQuery>,
    headers: HeaderMap,
) -> Result<Response> {
    let p = api_principal(&state, &headers, org, id).await?;
    signed(&state, &p, id, query.reference.as_deref())
        .await
        .map(attachment)
}
async fn attestation_api(
    State(state): State<AppState>,
    Path((org, id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
) -> Result<Response> {
    let p = api_principal(&state, &headers, org, id).await?;
    attestation(&state, &p, id).await.map(json_attachment)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn a_file_that_brigalow_doesnt_sign_says_what_to_do() {
        let all = Takes {
            macros: true,
            programs: true,
            ..Default::default()
        };
        for takes in [Takes::default(), all] {
            let why = |name: &str| refusal(name, takes).unwrap();
            for end in WINDOWS_CHECKS {
                let why = why(&format!("a.{end}"));
                assert!(why.contains("Windows can check a signature"), "{why}");
            }
            // App Control doesn't stop batch files, and Windows has no signature for them.
            assert!(why("a.BAT").contains("Windows can\u{2019}t check"));
            assert!(why("a.bat").contains("App Control can\u{2019}t stop it"));
            assert!(why("a.py").contains("doesn\u{2019}t sign .py files"));
            assert!(why("a.vsdm").contains("save it as .vsdx"));
            // It doesn't know whether there are any.
            for name in ["a.accdb", "a.mdb", "a.accda", "a.mpp", "a.mpt"] {
                assert!(why(name).contains("can\u{2019}t tell whether"), "{name}");
            }
            assert!(why("VbaProject.otm").contains("Outlook"));
        }
        assert_eq!(refusal("Show.ppsm", all), None);
        assert!(refusal("Show.ppsm", Takes::default())
            .unwrap()
            .contains("isn\u{2019}t turned on"));
        assert!(refusal("Show.pps", all).unwrap().contains("as .ppsm"));
    }
    #[test]
    fn a_database_that_doesnt_answer_never_fails_a_file() {
        use brigalow_store::Error;
        let said = |error| settled::<()>(Err(error).map_err(stop("threat_check_failed")));
        // The error goes back up, so nothing is recorded and another go is started.
        assert!(matches!(said(Error::Unreachable), Err(Error::Unreachable)));
        // Anything else would only happen again.
        for error in [Error::Database, Error::Invalid, Error::Conflict] {
            assert!(matches!(said(error), Ok(Err("threat_check_failed"))));
        }
        assert!(matches!(settled(Ok(7)), Ok(Ok(7))));
        let broken: std::result::Result<(), Stop> = Err("script_encoding".into());
        assert!(matches!(settled(broken), Ok(Err("script_encoding"))));
    }
    #[tokio::test]
    async fn a_script_waits_behind_one_program_at_most() {
        let target = crate::scanner::Target::Http {
            url: "http://127.0.0.1:1/".parse().unwrap(),
            windows: None,
            token: "x".repeat(32).into(),
        };
        let scanner = tokio::task::spawn_blocking(|| Scanner::new(target).unwrap());
        let binding = Binding {
            org: Uuid::from_u128(1),
            project: Uuid::from_u128(2),
            auto_policy: "a".into(),
            review_policy: "b".into(),
            macro_policy: None,
            program_policy: None,
            macros: false,
            programs: true,
            without_review: WithoutReview::Nothing,
        };
        let service = Service::new(vec![binding], scanner.await.unwrap(), 3, 5).unwrap();
        let first = service.turn(Kind::Program, 3, false).await.unwrap();
        let order = Arc::new(Mutex::new(vec![]));
        let mut waiting = vec![];
        // Three more programs are sent, and then somebody's urgent script.
        for (kind, name) in [
            (Kind::Program, "program"),
            (Kind::Program, "program"),
            (Kind::Program, "program"),
            (Kind::Script, "script"),
        ] {
            let (service, order) = (service.clone(), order.clone());
            let places = places(kind, 1, 3);
            waiting.push(tokio::spawn(async move {
                let _turn = service.turn(kind, places, false).await.unwrap();
                order.lock().unwrap().push(name);
            }));
            tokio::task::yield_now().await;
        }
        drop(first);
        for one in waiting {
            one.await.unwrap();
        }
        assert_eq!(
            *order.lock().unwrap(),
            ["script", "program", "program", "program"]
        );
    }
    #[test]
    fn more_checks_at_once_never_means_more_in_memory() {
        const MB: usize = 1_048_576;
        // As it's always been: three files of any size, and a program alone.
        for size in [0, 1, 5 * MB, intake::MAX_SCRIPT_BYTES] {
            assert_eq!(places(Kind::Script, size, 3), 1, "{size}");
        }
        assert_eq!(places(Kind::Program, 1, 3), 3);
        for all in 1..=20u32 {
            assert_eq!(places(Kind::Script, 100_000, all), 1);
            assert_eq!(places(Kind::Program, 100, all), all);
            for size in (1..=20).map(|n| n * MB) {
                let each = places(Kind::Macros, size, all);
                assert!((1..=all).contains(&each));
                assert!((all / each) as usize * size <= CONTENTS_AT_ONCE.max(size));
            }
            // Someone with one file never waits for a whole folder.
            assert!(all < 2 || for_folders(all) < all);
        }
        assert_eq!((for_folders(1), for_folders(3), for_folders(6)), (1, 2, 4));
    }
    #[test]
    fn a_refused_name_says_what_to_do() {
        let takes = |macros, programs| Takes {
            macros,
            programs,
            without_review: WithoutReview::Plain,
        };
        let of = |name: &str, macros| refusal(name, takes(macros, false)).unwrap_or_default();
        assert_eq!(of("Get-Report.ps1", false), "");
        assert_eq!(of("Budget 2027.XLSM", true), "");
        assert!(of("Budget.xlsm", false).contains("turned on for this project"));
        assert!(of("Budget.xls", true).contains("save it as .xlsm"));
        assert!(of("Letter.dot", true).contains("save it as .dotm"));
        assert!(of("Budget.xlsx", true).contains("can\u{2019}t have macros"));
        assert!(of("Budget#1.xlsm", true).starts_with("Rename"));
        assert!(
            of("setup.zip", true).contains(".docm") && !of("setup.zip", false).contains(".docm")
        );
        assert!(of("setup.exe", true).contains("programs and installers isn\u{2019}t turned on"));
        let of = |name: &str| refusal(name, takes(false, true)).unwrap_or_default();
        assert_eq!(of("Setup 2.1.MSI"), "");
        assert!(of("usb.sys").contains("Microsoft\u{2019}s own signature"));
        assert!(of("tools.zip").contains("inside it"));
        assert!(of("notes.txt").contains(".exe") && !of("notes.txt").contains(".docm"));
    }
    #[test]
    fn the_file_chooser_offers_only_what_is_allowed() {
        let only = |types: &[&str]| types.iter().map(|t| t.to_string()).collect::<Vec<_>>();
        let none = Takes::default();
        let all = Takes {
            macros: true,
            programs: true,
            without_review: WithoutReview::Plain,
        };
        assert!(choices(none, None) == (none, ".ps1,.psm1,.psd1,.ps1xml".into()));
        let every = choices(all, None).1;
        assert!(every.contains(".psd1,.ps1xml,.docm,") && every.ends_with(".exe,.dll,.ocx,.msi"));
        assert!(choices(all, Some(&only(&["psm1"]))) == (none, ".psm1".into()));
        assert!(choices(all, Some(&only(&["office"])))
            .1
            .starts_with(".docm"));
        let some = choices(none, Some(&only(&["ps1", "office", "program"])));
        assert!(some == (none, ".ps1".into()));
    }

    #[test]
    fn visible_line_marks_disguises_and_reports_truncation() {
        assert_eq!(visible_line("Write-Output 'ok'"), "Write-Output 'ok'");
        assert_eq!(
            visible_line("a\u{202e}b\u{200b}c"),
            "a\u{27e8}U+202E\u{27e9}b\u{27e8}U+200B\u{27e9}c"
        );
        assert_eq!(
            visible_line("a\u{a0}b\u{3000}\u{fe0f}"),
            "a\u{27e8}U+00A0\u{27e9}b\u{27e8}U+3000\u{27e9}\u{27e8}U+FE0F\u{27e9}"
        );
        // A message can be hidden in characters that only pick how others are drawn. An emoji has one of its own.
        assert_eq!(
            visible_line("$a = '\u{fe03}\u{e0143}' # \u{26a0}\u{fe0f}\u{fe0f}\u{8}"),
            "$a = '\u{27e8}U+FE03\u{27e9}\u{27e8}U+E0143\u{27e9}' # \u{26a0}\u{fe0f}\u{27e8}U+FE0F\u{27e9}\u{27e8}U+0008\u{27e9}"
        );
        let long = "x".repeat(LONGEST_LINE + 7);
        let shown = visible_line(&long);
        assert!(shown.starts_with(&"x".repeat(LONGEST_LINE)));
        assert!(shown.ends_with(
            "\u{27e8}7 more characters on this line. Download it to read them.\u{27e9}"
        ));
    }

    #[test]
    fn pre_upload_warning_matches_which_keys_are_off() {
        let org = Uuid::from_u128(1);
        let other_org = Uuid::from_u128(2);
        let p1 = Uuid::from_u128(10);
        let p2 = Uuid::from_u128(20);
        let binding = |org, project, auto: &str, review: &str, without_review| Binding {
            org,
            project,
            auto_policy: auto.into(),
            review_policy: review.into(),
            macro_policy: None,
            program_policy: None,
            macros: false,
            programs: false,
            without_review,
        };
        let stopped = |project, policy: &str, why| Silent {
            project,
            policy: policy.into(),
            key: Uuid::from_u128(if policy.starts_with("auto") { 70 } else { 71 }),
            why,
        };
        // Whether a key is off or its certificate has expired makes no difference to the heading.
        let no_key_heading = |bindings: &[Binding], org, project, names: &[(Uuid, String)]| {
            let without = |why| {
                let policies = names.iter().map(|(p, n)| stopped(*p, n, why));
                policies.collect::<Vec<_>>()
            };
            let of = |why| no_key_notice(bindings, org, (project, None), &without(why));
            let said = |n: Option<NoKey>| n.map(|n| (n.heading, n.why)).unzip();
            let (off, why) = said(of(Stops::Off));
            let (ended, expired) = said(of(Stops::Ended));
            assert_eq!(off, ended);
            // Authors hear the same thing, whoever turned the key off.
            assert_eq!(why, said(of(Stops::Revoked)).1);
            assert!(why.is_none_or(|why| why.contains("turned off")));
            assert!(expired.is_none_or(|why| why == "A signing certificate has expired."));
            off
        };
        let nothing = Some(Cow::from("Nothing can be signed right now"));
        let some = Some(Cow::from("Some files can\u{2019}t be signed right now"));

        // Empty bindings or another organisation never warn.
        assert_eq!(no_key_heading(&[], org, None, &[]), None);
        assert_eq!(no_key_heading(&[], org, None, &[(p1, "auto".into())]), None);

        // Single project using both auto and review policies.
        let one = [binding(org, p1, "auto", "review", WithoutReview::Plain)];
        assert_eq!(no_key_heading(&one, org, None, &[]), None);
        assert_eq!(
            no_key_heading(&one, other_org, None, &[(p1, "auto".into())]),
            None
        );
        // Retired policy that is no longer bound to uploads doesn't warn.
        assert_eq!(no_key_heading(&one, org, None, &[(p1, "old".into())]), None);
        // Turning off either policy's key warns about some files; turning off both warns about all.
        assert_eq!(
            no_key_heading(&one, org, None, &[(p1, "auto".into())]),
            some
        );
        assert_eq!(
            no_key_heading(&one, org, None, &[(p1, "review".into())]),
            some
        );
        assert_eq!(
            no_key_heading(
                &one,
                org,
                None,
                &[(p1, "auto".into()), (p1, "review".into())]
            ),
            nothing
        );

        // When every upload needs review, only the review policy's key matters.
        let review_only = [binding(org, p1, "auto", "review", WithoutReview::Nothing)];
        assert_eq!(
            no_key_heading(&review_only, org, None, &[(p1, "auto".into())]),
            None
        );
        assert_eq!(
            no_key_heading(&review_only, org, None, &[(p1, "review".into())]),
            nothing
        );
        assert_eq!(
            no_key_heading(
                &review_only,
                org,
                None,
                &[(p1, "auto".into()), (p1, "review".into())]
            ),
            nothing
        );

        // Multi-project org: org-wide warns partially, project-scoped warns accurately for that folder.
        let two = [
            binding(org, p1, "auto-1", "review-1", WithoutReview::Reports),
            binding(org, p2, "auto-2", "review-2", WithoutReview::Plain),
        ];
        let p1_off = [(p1, "auto-1".into()), (p1, "review-1".into())];
        assert_eq!(no_key_heading(&two, org, None, &p1_off), some);
        assert_eq!(no_key_heading(&two, org, Some(p1), &p1_off), nothing);
        assert_eq!(no_key_heading(&two, org, Some(p2), &p1_off), None);
        let all_off = [
            (p1, "auto-1".into()),
            (p1, "review-1".into()),
            (p2, "auto-2".into()),
            (p2, "review-2".into()),
        ];
        assert_eq!(no_key_heading(&two, org, None, &all_off), nothing);
        let both = [
            stopped(p1, "auto-1", Stops::Off),
            stopped(p2, "auto-2", Stops::Ended),
        ];
        let both = no_key_notice(&two, org, (None, None), &both).unwrap();
        assert!(both.why.contains("turned off") && both.why.contains("expired"));

        // Nobody can say whether the certificate was revoked. Files wait, so nobody is told not to upload.
        let unsure = [
            stopped(p1, "auto", Stops::Unknown),
            stopped(p1, "review", Stops::Unknown),
        ];
        let all = no_key_notice(&one, org, (None, None), &unsure).unwrap();
        assert_eq!(
            all.heading,
            "Files have to wait before they\u{2019}re signed"
        );
        assert!(all.why.contains("can\u{2019}t tell") && all.then == STILL_UPLOAD);
        let some = no_key_notice(&one, org, (None, None), &unsure[..1]).unwrap();
        assert!(some.heading.starts_with("Some files have to wait"));
        // A key that's off is worse, so that's what people hear.
        let mixed = [
            stopped(p1, "auto", Stops::Unknown),
            stopped(p1, "review", Stops::Off),
        ];
        let worse = no_key_notice(&one, org, (None, None), &mixed).unwrap();
        assert!(worse.heading.contains("can\u{2019}t be signed") && worse.then == WAIT);

        // The people who can fix it see each key once, with the reason.
        let halt = halt_notice(&one, org, &mixed, &["pki.example".into()]).unwrap();
        assert!(!halt.waits && halt.keys.len() == 2 && halt.has(Stops::Off));
        let halt = halt_notice(&two, org, &[stopped(p1, "auto-1", Stops::Revoked)], &[]);
        assert_eq!(halt.unwrap().keys[0].why, Stops::Revoked);
        let ended = halt_notice(&one, org, &[stopped(p1, "auto", Stops::Ended)], &[]);
        assert!(ended.unwrap().without_ended().is_none());
        assert!(halt_notice(&one, other_org, &mixed, &[]).is_none());

        // AT-POL-07: programs have a policy of their own, so people with a script aren't told to wait for its key.
        let own = [Binding {
            macros: true,
            programs: true,
            program_policy: Some("programs".into()),
            ..binding(org, p1, "auto", "review", WithoutReview::Plain)
        }];
        let off = [stopped(p1, "programs", Stops::Off)];
        let all = no_key_notice(&own, org, (None, None), &off).unwrap();
        assert_eq!(all.heading, "Programs can\u{2019}t be signed right now");
        assert!(all.then == WAIT_WITH_THOSE);
        let for_one = |kind| no_key_notice(&own, org, (Some(p1), Some(kind)), &off);
        assert!(for_one(Kind::Script).is_none() && for_one(Kind::Macros).is_none());
        let program = for_one(Kind::Program).unwrap();
        assert_eq!(program.heading, "Nothing can be signed right now");
        let halt = halt_notice(&own, org, &off, &[]).unwrap();
        assert_eq!(halt.heading, "Programs can\u{2019}t be signed right now");
        let waits = [stopped(p1, "programs", Stops::Unknown)];
        let waits = no_key_notice(&own, org, (None, None), &waits).unwrap();
        assert!(waits.heading.starts_with("Programs have to wait") && waits.then == STILL_UPLOAD);
        // In another project, programs are signed as usual.
        let elsewhere = binding(org, p2, "auto-2", "review-2", WithoutReview::Plain);
        let two = [own[0].clone(), elsewhere];
        let some = no_key_notice(&two, org, (None, None), &off).unwrap();
        assert!(some.heading.starts_with("Some files can") && some.then == WAIT);
        let here = no_key_notice(&two, org, (Some(p1), None), &off).unwrap();
        assert!(here.heading.starts_with("Programs can"));
        // Scripts and macros are signed under the other one.
        let off = [stopped(p1, "review", Stops::Off)];
        let some = no_key_notice(&own, org, (None, None), &off).unwrap();
        assert_eq!(some.heading, "Some files can\u{2019}t be signed right now");
        assert!(no_key_notice(&own, org, (None, Some(Kind::Program)), &off).is_none());
    }
    /// A key that's off where it's kept only holds files up, and nobody reads that it was Brigalow's or the authority's doing.
    #[test]
    fn a_key_that_is_off_where_its_kept_says_so() {
        let one = two_projects(None).remove(0);
        let off = |policy: &str, why| Silent {
            project: one.project,
            policy: policy.into(),
            key: Uuid::from_u128(70),
            why,
        };
        let both = ["auto", "review"].map(|p| off(p, Stops::KeptOff));
        let bindings = std::slice::from_ref(&one);
        let said = no_key_notice(bindings, one.org, (None, None), &both).unwrap();
        assert_eq!(
            said.heading,
            "Files have to wait before they\u{2019}re signed"
        );
        assert!(said
            .why
            .contains("turned off where your organisation keeps it"));
        assert_eq!(said.then, STILL_UPLOAD);
        let halt = halt_notice(bindings, one.org, &both, &[]).unwrap();
        assert!(halt.waits && halt.has(Stops::KeptOff) && halt.keys.len() == 1);
        // One that's off for good is the bigger news.
        let mixed = [off("auto", Stops::KeptOff), off("review", Stops::Off)];
        assert!(!halt_notice(bindings, one.org, &mixed, &[]).unwrap().waits);
    }
    fn two_projects(program_policy: Option<&str>) -> Vec<Binding> {
        let one = |project| Binding {
            org: Uuid::from_u128(1),
            project: Uuid::from_u128(project),
            auto_policy: "auto".into(),
            review_policy: "review".into(),
            macro_policy: None,
            program_policy: program_policy.map(Into::into),
            macros: true,
            programs: true,
            without_review: WithoutReview::Plain,
        };
        vec![one(2), one(3)]
    }
    /// AT-TEAM-19: what's missing is counted for each project and each kind of file, and said to whoever can only wait.
    #[test]
    fn a_project_without_its_key_or_policies_isnt_ready() {
        let [pay, fin] = [2, 3].map(Uuid::from_u128);
        let policy = |project: Uuid, name: &str, approved: bool| Policy {
            id: Uuid::new_v4(),
            name: name.into(),
            project,
            key: Uuid::from_u128(70),
            purpose: Purpose::Intake,
            claims: Default::default(),
            algorithms: vec![],
            timestamp: brigalow_core::policy::Timestamp::Disabled,
            approval: approved.then(|| brigalow_core::approvals::Rule {
                approvers: vec!["role:approver".into()],
                required: 1,
                ttl_seconds: 600,
            }),
            gates: vec![],
            attestation: false,
            attestation_key: None,
            people_and_tokens: false,
            digest: Default::default(),
        };
        let both = two_projects(None);
        let names = [(pay, "Payroll".to_string()), (fin, "Finance".to_string())];
        let mut made = vec![policy(pay, "auto", false), policy(pay, "review", true)];
        let found = unready(&both, (None, None), &made, &[pay]);
        assert_eq!(
            found,
            [Unready {
                project: fin,
                policies: vec!["auto".into(), "review".into()],
                needs_key: true,
                nothing: true,
            }]
        );
        // Somebody who can send to both reads which one it is. In the project itself, "here" is enough, and the other hears nothing.
        let said = not_yet(2, &found, &names).unwrap();
        assert_eq!(said.heading, "Files for Finance can\u{2019}t be signed yet");
        assert!(said
            .why
            .starts_with("A key custodian has to add the project\u{2019}s signing key"));
        assert!(said.then.contains("doesn\u{2019}t take them until"));
        let here = not_yet(1, &unready(&both, (Some(fin), None), &made, &[pay]), &names);
        assert_eq!(
            here.unwrap().heading,
            "Files can\u{2019}t be signed here yet"
        );
        assert!(unready(&both, (Some(pay), None), &made, &[pay]).is_empty());

        // One without approvers doesn't count, and one that's there makes it "some".
        made.extend([policy(fin, "auto", false), policy(fin, "review", false)]);
        let found = unready(&both, (None, None), &made, &[pay, fin]);
        assert_eq!(found[0].policies, ["review"]);
        assert!(!found[0].nothing && !found[0].needs_key);
        let said = not_yet(2, &found, &names).unwrap();
        assert_eq!(said.heading, "Some files can\u{2019}t be signed yet");
        let why = "This is about Finance. An administrator still has to make one of the project\u{2019}s policies.";
        assert_eq!(said.why, why);
        assert!(!said.why.contains("Payroll"));
        made.push(policy(fin, "review", true));
        assert!(unready(&both, (None, None), &made, &[pay, fin]).is_empty());
        assert!(not_yet(2, &[], &names).is_none());

        // With a policy of their own, only programs wait for it.
        let own = two_projects(Some("programs"));
        let program = unready(&own, (Some(pay), Some(Kind::Program)), &made, &[pay]);
        assert!(program[0].nothing && program[0].policies == ["programs"]);
        assert!(unready(&own, (Some(pay), Some(Kind::Script)), &made, &[pay]).is_empty());
        let all = unready(&own, (Some(pay), None), &made, &[pay]);
        assert!(!all[0].nothing);
        // If a person approves everything, nobody needs the other policy.
        let mut careful = two_projects(None);
        careful[0].without_review = WithoutReview::Nothing;
        let only = [policy(pay, "review", true)];
        assert!(unready(&careful, (Some(pay), None), &only, &[pay]).is_empty());
    }
    #[test]
    fn at_pol_07_each_kind_of_file_has_the_policy_it_was_given() {
        let plain = Binding {
            org: Uuid::from_u128(1),
            project: Uuid::from_u128(2),
            auto_policy: "auto".into(),
            review_policy: "review".into(),
            macro_policy: None,
            program_policy: None,
            macros: true,
            programs: true,
            without_review: WithoutReview::Plain,
        };
        let kinds = [Kind::Script, Kind::Macros, Kind::Program];
        let under = |b: &Binding| kinds.map(|k| b.reviewed_under(k).to_string());
        let uses = |macros, programs| Uses {
            macros,
            programs,
            ..Uses::default()
        };
        // As it was before there were others.
        assert_eq!(under(&plain), ["review"; 3]);
        let two = [("auto", Uses::AUTOMATIC), ("review", Uses::REVIEWED)];
        assert_eq!(plain.uses(), two);

        let own = Binding {
            macro_policy: Some("macros".into()),
            program_policy: Some("programs".into()),
            ..plain.clone()
        };
        assert_eq!(under(&own), ["review", "macros", "programs"]);
        assert_eq!(
            own.uses()[2..],
            [
                ("macros", uses(true, false)),
                ("programs", uses(false, true))
            ]
        );
        // One policy for both, or the one that everything else uses.
        let same = Binding {
            macro_policy: Some("strict".into()),
            program_policy: Some("strict".into()),
            ..plain.clone()
        };
        assert_eq!(same.uses()[2..], [("strict", uses(true, true))]);
        let again = Binding {
            program_policy: Some("review".into()),
            ..plain.clone()
        };
        assert_eq!(again.uses(), two);
        // A kind that isn't taken needs no policy now, but a credential for it still counts as this project's.
        let off = Binding {
            programs: false,
            ..own.clone()
        };
        assert!(off.uses().iter().all(|(name, _)| *name != "programs"));
        assert!(off.named().any(|name| name == "programs"));

        let start = |b: Binding| {
            let target = crate::scanner::Target::Http {
                url: "http://127.0.0.1:1/".parse().unwrap(),
                windows: None,
                token: zeroize::Zeroizing::new("t".repeat(32)),
            };
            Service::new(vec![b], Scanner::new(target).unwrap(), 3, 5).err()
        };
        assert_eq!(start(own.clone()), None);
        assert_eq!(start(off), None);
        for name in ["", "auto"] {
            let macros = Binding {
                macro_policy: Some(name.into()),
                ..own.clone()
            };
            assert!(start(macros).unwrap().starts_with("macro_policy must"));
            let programs = Binding {
                program_policy: Some(name.into()),
                ..own.clone()
            };
            assert!(start(programs).unwrap().starts_with("program_policy must"));
        }
    }
}
