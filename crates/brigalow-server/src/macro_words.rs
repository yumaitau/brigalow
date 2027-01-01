//! What the code in an Office file can do, in a few plain words, for its page and for the API. It's worked out from the code
//! each time, and nothing decides by it.
use crate::intake::{line_link, visible_line, Reading};
use brigalow_core::macros::summary::{self, Said, Summary};
use brigalow_crypto::office;
use std::{
    collections::HashMap,
    sync::{Arc, LazyLock, Mutex},
};

pub(crate) struct Line {
    pub says: String,
    /// What to call each place, and where it is.
    pub places: Vec<(String, String)>,
    pub more: usize,
}
pub(crate) struct Words {
    pub hides: Vec<Line>,
    pub can: Vec<Line>,
    pub unsure: Vec<Line>,
    /// In one sentence. Empty if the rules can't say that about anything.
    pub absent: String,
}
impl Words {
    /// `showing` is the part of the code that the page shows, so that a link can go to another part.
    pub(crate) fn of(reading: &Reading, showing: usize) -> Option<Self> {
        let all = reading.summary.as_ref()?;
        let line = |s: &Said| Line {
            says: visible_line(&s.says),
            places: s
                .lines
                .iter()
                .map(|l| (reading.place(*l), line_link(*l, showing)))
                .collect(),
            more: s.more,
        };
        let list = |said: &[Said]| said.iter().map(line).collect();
        Some(Self {
            hides: list(&all.hides),
            can: list(&all.can),
            unsure: list(&all.unsure),
            absent: one_sentence(&all.absent),
        })
    }
}
fn one_sentence(all: &[&str]) -> String {
    let text = match all {
        [] => return String::new(),
        [one] => (*one).into(),
        [front @ .., last] => format!("{} or {last}", front.join(", ")),
    };
    let (first, rest) = text.split_at(1);
    first.to_uppercase() + rest
}

/// How many answers to keep. A build asks every few seconds while it waits for a person, and reading the file each time
/// would be a lot of work for the same words.
const KEPT: usize = 200;
type Kept = HashMap<(String, String), Arc<serde_json::Value>>;
static ANSWERS: LazyLock<Mutex<Kept>> = LazyLock::new(Default::default);
fn kept() -> std::sync::MutexGuard<'static, Kept> {
    ANSWERS.lock().unwrap_or_else(|e| e.into_inner())
}
/// What the API said about this file before, by its name and fingerprint.
pub(crate) fn said(name: &str, sha256: &str) -> Option<Arc<serde_json::Value>> {
    kept().get(&(name.into(), sha256.into())).cloned()
}
/// The same lines as on the page. Slow for a large file, so never call it on an async thread.
pub(crate) fn answer(name: &str, sha256: &str, content: &[u8]) -> Option<Arc<serde_json::Value>> {
    let listing = office::inspect(name, content).ok()?;
    let names = listing.modules.iter().map(|m| m.name.as_str());
    let answer = Arc::new(json(&summary::of(&listing.text, names)));
    let mut all = kept();
    if all.len() >= KEPT {
        all.clear();
    }
    all.insert((name.into(), sha256.into()), answer.clone());
    Some(answer)
}
fn json(all: &Summary) -> serde_json::Value {
    serde_json::json!({
        "about": summary::ABOUT,
        "may_be_incomplete": all.hides,
        "can": all.can,
        "cannot_tell": all.unsure,
        "looked_for_and_not_found": all.absent,
        "cannot_see": summary::UNSEEN,
    })
}
