//! What the code in an Office file can do, in a few plain words, for its page and for the API. It's worked out from the code
//! each time, and nothing decides by it.
use crate::intake::{line_link, visible_line, Reading};
use brigalow_core::macros::summary::{self, Said, Summary};
use brigalow_crypto::office;
use std::{
    collections::HashMap,
    sync::{Arc, LazyLock, Mutex},
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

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
    /// What no rule recognised, in one sentence. Empty if there's nothing like that, or nobody can say.
    pub absent: String,
    pub left_out: Option<&'static str>,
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
            left_out: all.left_out,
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

/// How many files to keep the lines of. A page asks again every few seconds while it waits for something, and so does a build.
/// Reading the code each time would be a lot of work for the same words.
const KEPT: usize = 200;
type Kept = HashMap<(String, String), Arc<Summary>>;
static LINES: LazyLock<Mutex<Kept>> = LazyLock::new(Default::default);
fn lines() -> std::sync::MutexGuard<'static, Kept> {
    LINES.lock().unwrap_or_else(|e| e.into_inner())
}
/// How many Office files are read at once. Many open pages can't use up every processor then.
const AT_ONCE: usize = 2;
static TURNS: LazyLock<Arc<Semaphore>> = LazyLock::new(|| Arc::new(Semaphore::new(AT_ONCE)));
/// Waits for a turn to read one, without keeping a thread. Hand it to the thread that reads, so that the turn lasts as long as
/// the reading does, even if nobody waits for the answer any more.
pub(crate) async fn turn() -> Option<OwnedSemaphorePermit> {
    TURNS.clone().acquire_owned().await.ok()
}
/// The lines for a file that was read before, by its name and fingerprint.
pub(crate) fn kept(name: &str, sha256: &str) -> Option<Arc<Summary>> {
    lines().get(&(name.into(), sha256.into())).cloned()
}
/// What the code can do. Slow for a large file that wasn't read before, so never call it on an async thread.
pub(crate) fn summary<'a>(
    (name, sha256): (&str, &str),
    code: &str,
    modules: impl Iterator<Item = &'a str>,
) -> Arc<Summary> {
    if let Some(known) = kept(name, sha256) {
        return known;
    }
    let all = Arc::new(summary::of(code, modules));
    let mut lines = lines();
    if lines.len() >= KEPT {
        lines.clear();
    }
    lines.insert((name.into(), sha256.into()), all.clone());
    all
}
/// The same for the API, which has only the file. Never call it on an async thread either.
pub(crate) fn read(name: &str, sha256: &str, content: &[u8]) -> Option<Arc<Summary>> {
    let listing = office::inspect(name, content).ok()?;
    let modules = listing.modules.iter().map(|m| m.name.as_str());
    Some(summary((name, sha256), &listing.text, modules))
}
/// The same lines as on the page.
pub(crate) fn json(all: &Summary) -> serde_json::Value {
    serde_json::json!({
        "about": summary::ABOUT,
        "may_be_incomplete": all.hides,
        "can": all.can,
        "cannot_tell": all.unsure,
        "not_recognised": all.absent,
        "not_recognised_means": all.left_out.unwrap_or(summary::LOOK),
        "cannot_see": summary::UNSEEN,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use brigalow_crypto::office::sample::Sample;
    use std::time::Duration;

    /// AT-MAC-07
    #[test]
    fn a_file_is_read_once_for_the_page_and_the_api() {
        let file = Sample::new("xlsm", "Sub A()\r\n    Shell \"calc\"\r\nEnd Sub\r\n").build();
        let mut page = Reading::of("Once.xlsm", &file);
        assert!(page.summary.is_none());
        page.summarise("Once.xlsm", "read-once");
        let first = page.summary.unwrap();
        // This one has other bytes, and the same fingerprint. So these lines can only be the ones that were kept.
        assert!(Arc::ptr_eq(
            &first,
            &summary(("Once.xlsm", "read-once"), "", std::iter::empty())
        ));
        assert!(Arc::ptr_eq(
            &first,
            &read("Once.xlsm", "read-once", &file).unwrap()
        ));
        assert!(!Arc::ptr_eq(
            &first,
            &read("Once.xlsm", "another", &file).unwrap()
        ));
        for n in 0..KEPT + 5 {
            summary(("Many.xlsm", &n.to_string()), "", std::iter::empty());
        }
        assert!(lines().len() <= KEPT);
    }
    /// AT-MAC-07: with one thread for everything else, which has to stay free.
    #[tokio::test]
    async fn only_a_few_files_are_read_at_once_and_waiting_blocks_nobody() {
        let mut taken = vec![];
        for _ in 0..AT_ONCE {
            taken.push(turn().await.unwrap());
        }
        let short = Duration::from_millis(50);
        assert!(tokio::time::timeout(short, turn()).await.is_err());
        let waiting = tokio::spawn(turn());
        // The one that waits has given the thread back, or this would never run.
        tokio::task::yield_now().await;
        assert!(!waiting.is_finished());
        taken.pop();
        let next = tokio::time::timeout(Duration::from_secs(5), waiting).await;
        assert!(next.unwrap().unwrap().is_some());
    }
}
