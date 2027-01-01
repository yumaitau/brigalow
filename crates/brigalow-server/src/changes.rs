//! What's different since the last version of a file that was signed, so a reviewer can start with what's new. It never
//! replaces the whole source, which is always on the same page, and it decides nothing.
//!
//! Someone trying to slip a bad change past a reviewer chooses what's uploaded, so this says what it didn't compare, who
//! read the earlier version, and when it couldn't show everything.
use crate::{
    intake::{line_link, visible_line, visible_pieces, Reading, LONGEST_LINE},
    outcome::{self, When},
    people::People,
    web::Result,
    AppState,
};
use brigalow_core::{intake::Finding, rbac::Principal};
use brigalow_store::again::Which;
use brigalow_store::intake::{Earlier, Listed};
use similar::{Algorithm, ChangeTag, DiffTag, TextDiff};
use std::time::Duration;
use uuid::Uuid;

/// Lines that didn't change, shown around each change.
const AROUND: usize = 3;
/// Changed and unchanged lines shown in all. Someone changing more than this has to be read from start to finish.
const MOST_SHOWN: usize = 400;
/// Longer files aren't compared, because it takes too long.
const MOST_LINES: usize = 50_000;
/// After this, the comparison is still right, but may show more lines than it needs to.
const PATIENCE: Duration = Duration::from_millis(400);

/// The last version that was signed, and what's different.
pub(crate) struct Changes {
    pub id: Uuid,
    pub signed: When,
    pub who: String,
    pub why: String,
    /// It was signed automatically, so no person has ever read it.
    pub unread: bool,
    /// Where it came from, if it came in a folder.
    pub place: Option<String>,
    /// Why nobody should use that version any more, if they shouldn't.
    pub blocked: Option<String>,
    /// Brigalow no longer has it. What's left is its record, with its fingerprint.
    pub deleted: bool,
    pub found: Found,
}
/// A reviewer turned down an earlier version, and nothing has been signed since.
pub(crate) struct TurnedDown {
    pub id: Uuid,
    pub who: String,
    pub at: When,
    pub reason: Option<String>,
    /// They said later that it was a mistake, and why.
    pub mistaken: bool,
    pub why_mistaken: Option<String>,
}
#[derive(Debug, PartialEq)]
pub(crate) enum Found {
    /// Byte for byte.
    Same,
    /// The code is the same, but the file isn't.
    SameCode,
    /// It isn't the same file, and Brigalow has deleted its copy, so nobody can say what's different.
    Gone,
    /// Hardly any of it matches.
    Unlike,
    TooLong,
    Changed {
        added: usize,
        removed: usize,
        parts: Vec<Part>,
        /// Changed lines there wasn't room for.
        more: usize,
        /// Part of a changed line was too long to show.
        cut: bool,
        /// Other lines that differ only in the spaces at their start or end. Only counted if there are too many to show.
        spaces: usize,
    },
}
impl Found {
    /// How many lines were added or removed.
    fn size(&self) -> usize {
        match self {
            Self::Changed { added, removed, .. } => added + removed,
            _ => usize::MAX,
        }
    }
    /// "3 lines added and 1 removed"
    pub(crate) fn tally(&self) -> String {
        let Self::Changed { added, removed, .. } = self else {
            return String::new();
        };
        let lines = |n: usize| if n == 1 { "line" } else { "lines" };
        match (*added, *removed) {
            (0, 0) => "No line has different code".into(),
            (n, 0) => format!("{n} {} added, and none removed", lines(n)),
            (0, n) => format!("{n} {} removed, and none added", lines(n)),
            (a, r) => format!("{a} {} added and {r} removed", lines(a)),
        }
    }
}
/// A run of lines with something changed in it.
#[derive(Debug, PartialEq)]
pub(crate) struct Part {
    /// The first line that changed: "Line 12", or "Module1, line 4" in an Office file.
    pub place: String,
    pub href: String,
    pub lines: Vec<Line>,
}
#[derive(Debug, PartialEq)]
pub(crate) struct Line {
    pub mark: Mark,
    /// Its number in the version being reviewed. A removed line hasn't got one.
    pub number: Option<usize>,
    /// The line in pieces, and whether each one is what changed in it.
    pub text: Vec<(bool, String)>,
}
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum Mark {
    Added,
    Removed,
    Same,
}
impl Mark {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Added => "added",
            Self::Removed => "removed",
            Self::Same => "same",
        }
    }
    pub(crate) fn sign(self) -> &'static str {
        match self {
            Self::Added => "+",
            Self::Removed => "\u{2212}",
            Self::Same => "",
        }
    }
    /// For a screen reader, which can't see the colour or tell a minus sign from a dash.
    pub(crate) fn spoken(self) -> &'static str {
        match self {
            Self::Added => "Added: ",
            Self::Removed => "Removed: ",
            Self::Same => "",
        }
    }
}
/// Slow for a big file, so never call it on an async thread. `showing` is the page of the source that's open.
fn compare(old: &str, new: &Reading, showing: usize) -> Found {
    let (before, after): (Vec<&str>, Vec<&str>) =
        (old.lines().collect(), new.text.lines().collect());
    if before == after {
        return Found::SameCode;
    }
    if before.len().max(after.len()) > MOST_LINES {
        return Found::TooLong;
    }
    let found = differences(&before, &after, new, showing, |l| l);
    if let Found::Changed { more: 0, .. } = found {
        return found;
    }
    let small = found.size();
    // Somebody may have indented the whole file. One real change among thousands of those is what a reviewer has to see.
    match differences(&before, &after, new, showing, without_spaces) {
        better @ Found::Changed { .. } if better.size() < small => better,
        _ => found,
    }
}
/// A line without the spaces around it, unless they decide what the code around it means: where text over several lines ends,
/// and after a mark that carries a line on.
fn without_spaces(line: &str) -> &str {
    let bare = line.trim_matches([' ', '\t']);
    let matters = ["'@", "\"@", "@'", "@\""]
        .iter()
        .any(|mark| bare.contains(mark))
        || bare.ends_with('`');
    if matters {
        line
    } else {
        bare
    }
}
/// `as_seen` is what two lines have to share to count as the same. What's shown is always the whole line.
fn differences(
    before: &[&str],
    after: &[&str],
    new: &Reading,
    showing: usize,
    as_seen: fn(&str) -> &str,
) -> Found {
    let old_lines: Vec<&str> = before.iter().map(|l| as_seen(l)).collect();
    let new_lines: Vec<&str> = after.iter().map(|l| as_seen(l)).collect();
    let diff = TextDiff::configure()
        .algorithm(Algorithm::Patience)
        .timeout(PATIENCE)
        .diff_slices(&old_lines, &new_lines);
    if diff.ratio() < 0.3 && before.len() + after.len() > 20 {
        return Found::Unlike;
    }
    let (mut added, mut removed, mut shown, mut more) = (0, 0, 0, 0);
    let (mut parts, mut cut) = (vec![], false);
    // Lines that are taken to be the same, and aren't quite.
    let mut spaces = 0;
    for op in diff.ops().iter().filter(|op| op.tag() == DiffTag::Equal) {
        let pairs = op.old_range().zip(op.new_range());
        spaces += pairs.filter(|(o, n)| before[*o] != after[*n]).count();
    }
    for group in diff.grouped_ops(AROUND) {
        let mut lines = vec![];
        for op in &group {
            let (old, new_lines) = (op.old_range(), op.new_range());
            for change in diff.iter_changes(op) {
                let mark = match change.tag() {
                    ChangeTag::Insert => Mark::Added,
                    ChangeTag::Delete => Mark::Removed,
                    ChangeTag::Equal => Mark::Same,
                };
                added += usize::from(mark == Mark::Added);
                removed += usize::from(mark == Mark::Removed);
                if shown >= MOST_SHOWN {
                    more += usize::from(mark != Mark::Same);
                    continue;
                }
                shown += 1;
                let text = match (change.old_index(), change.new_index()) {
                    (_, Some(i)) => after[i],
                    (Some(i), None) => before[i],
                    (None, None) => change.value(),
                };
                cut |= mark != Mark::Same && text.chars().nth(LONGEST_LINE).is_some();
                // Where some lines took the place of others, each is held up against the one it's most like.
                let other = match (mark, change.old_index(), change.new_index()) {
                    (Mark::Added, _, Some(i)) => {
                        most_like(text, &before[old.clone()], i - new_lines.start)
                    }
                    (Mark::Removed, Some(i), _) => {
                        most_like(text, &after[new_lines.clone()], i - old.start)
                    }
                    _ => "",
                };
                lines.push(Line {
                    mark,
                    number: change.new_index().and_then(|i| new.number(i)),
                    text: visible_pieces(&point_out(text, other)),
                });
            }
        }
        if !lines.is_empty() {
            let (place, href) = first_change(&group, new, after.len(), showing);
            parts.push(Part { place, href, lines });
        }
    }
    Found::Changed {
        added,
        removed,
        parts,
        more,
        cut,
        spaces,
    }
}
/// How much two lines have in common, in bytes of the first: from the start, and then back from the end.
fn in_common(line: &str, other: &str) -> (usize, usize) {
    let same = |(a, b): &(char, char)| a == b;
    // Nobody can see further into a line than this, so there's no use looking.
    let start = line
        .chars()
        .zip(other.chars())
        .take(LONGEST_LINE)
        .take_while(same);
    let start: usize = start.map(|(a, _)| a.len_utf8()).sum();
    let ends = line[start..]
        .chars()
        .rev()
        .zip(other[start..].chars().rev());
    let end = ends
        .take(LONGEST_LINE)
        .take_while(same)
        .map(|(a, _)| a.len_utf8())
        .sum();
    (start, end)
}
/// The line that `line` probably came from, or turned into. In a big block that's the one in the same position,
/// because comparing every line with every other takes too long.
fn most_like<'a>(line: &str, others: &[&'a str], position: usize) -> &'a str {
    if others.len() > 40 {
        return others.get(position).copied().unwrap_or_default();
    }
    let score = |other: &&&str| {
        let (start, end) = in_common(line, other);
        start + end
    };
    others
        .iter()
        .rev()
        .max_by_key(score)
        .copied()
        .unwrap_or_default()
}
/// Splits a line into what's the same as another at the start and the end, and what's different in between. So a swapped
/// letter or an extra space is pointed out even where nobody could see it. Lines with little in common stay whole.
fn point_out<'a>(line: &'a str, other: &str) -> [(bool, &'a str); 3] {
    let (start, end) = in_common(line, other);
    if line.len().max(other.len()) > (start + end) * 3 {
        return [(false, line), (false, ""), (false, "")];
    }
    let end = line.len() - end;
    [
        (false, &line[..start]),
        (true, &line[start..end]),
        (false, &line[end..]),
    ]
}
/// Where the first change is in the version being reviewed, or what comes after it if something was only taken out.
fn first_change(
    group: &[similar::DiffOp],
    new: &Reading,
    lines: usize,
    showing: usize,
) -> (String, String) {
    let changed = group.iter().find(|op| op.tag() != DiffTag::Equal);
    let start = changed.map_or(0, |op| op.new_range().start);
    let end = group.last().map_or(lines, |op| op.new_range().end);
    // An Office file's headings aren't lines anyone can go to.
    let line = (start..end).find(|i| new.number(*i).is_some());
    let line = line.unwrap_or(start).min(lines.saturating_sub(1)) + 1;
    let line = u32::try_from(line).unwrap_or(1);
    let place = new.place(line);
    let mut letters = place.chars();
    let place = letters.next().map_or(String::new(), |c| {
        c.to_uppercase().chain(letters).collect::<String>()
    });
    (place, line_link(line, showing))
}
#[cfg(test)]
pub(crate) fn sample(old: &str, new: &Reading, unread: bool) -> Changes {
    Changes {
        id: Uuid::from_u128(7),
        signed: When(1_793_600_000),
        who: "Sam Riley (sam.riley@example.gov.au)".into(),
        why: match unread {
            true => "signed automatically".into(),
            false => "approved by Priya Nair (priya.nair@example.gov.au)".into(),
        },
        unread,
        place: unread.then(|| "Operations scripts/Printers/Restart-PrintSpooler.ps1".into()),
        blocked: None,
        deleted: false,
        found: compare(old, new, 1),
    }
}
/// Which findings the earlier version didn't have, in the order they're shown. The line a finding is on often moves, so
/// that doesn't count. One that isn't new may still be about different code: this only knows what the rule said.
fn fresh(old: &Listed, new: &Listed) -> Vec<bool> {
    let of = |listed: &Listed| -> Vec<(String, String)> {
        let verdict = listed.intake.verdict.iter();
        let found = verdict.flat_map(|v| v.found());
        found
            .map(|f: &Finding| (f.rule.clone(), f.detail.clone()))
            .collect()
    };
    let mut before = of(old);
    let is_new = |f: (String, String)| match before.iter().position(|b| *b == f) {
        Some(i) => {
            before.swap_remove(i);
            false
        }
        None => true,
    };
    of(new).into_iter().map(is_new).collect()
}
/// What to tell someone about earlier versions of a file, from the ones they may see.
#[derive(Default)]
pub(crate) struct Before {
    pub changes: Option<Changes>,
    pub refused: Option<TurnedDown>,
    /// For each finding, whether the last signed version didn't have it.
    pub fresh: Vec<bool>,
}
pub(crate) async fn before(
    state: &AppState,
    p: &Principal,
    listed: &Listed,
    reading: Reading,
    showing: usize,
) -> Result<Before> {
    let tenant = state.store.acting_for(p);
    let own = (!p.sees_all_in(listed.intake.project)).then_some(p.actor.as_str());
    let id = listed.intake.id;
    let mut out = Before::default();
    let mut decided_at = i64::MIN;
    if let Some((old, content)) = tenant.earlier(id, Earlier::Signed, own).await? {
        let actors = crate::intake::involved(&old).into_iter();
        let people = People::load(&tenant, &p.actor, actors).await?;
        let deleted = content.is_none();
        let found = match content {
            _ if old.intake.sha256 == listed.intake.sha256 => Found::Same,
            None => Found::Gone,
            Some(content) => {
                let name = old.intake.name.clone();
                let turn = match brigalow_core::intake::kind(&name) {
                    brigalow_core::intake::Kind::Macros => crate::macro_words::turn().await,
                    _ => None,
                };
                let compared = tokio::task::spawn_blocking(move || {
                    let _turn = turn;
                    let old = Reading::of(&name, &content);
                    compare(&old.text, &reading, showing)
                });
                compared.await.unwrap_or(Found::TooLong)
            }
        };
        let feeds = crate::threats::of(&state.portal.threats, p.org_id);
        let late = crate::threats::late(&feeds, &tenant, Some(old.intake.id)).await?;
        let since = tenant.found_later(Which::One(old.intake.id)).await?.pop();
        let blocked = match since.filter(|f| f.blocked()) {
            Some(file) => {
                let file = crate::again::as_read_by(state, p, file).await?;
                match (file.stopped, file.read) {
                    (Some(reason), Some((who, _))) => {
                        let who = std::iter::once(who.as_str());
                        let by = People::load(&tenant, &p.actor, who.clone()).await?;
                        let by: String = who.map(|w| by.full(w)).collect();
                        Some(format!("{by} stopped it, and said: {reason}"))
                    }
                    (Some(why), None) => Some(why),
                    _ => file.later.reasons.first().map(|r| visible_line(&r.detail)),
                }
            }
            None => (!late.is_empty()).then(|| "It\u{2019}s on a threat list".into()),
        };
        let from = tenant.sources(&[old.intake.id]).await?;
        let from = from.into_values().next();
        let closed = old.request.as_ref().and_then(|r| r.closed_at);
        let signed = closed.unwrap_or(old.created_at);
        // Someone may have turned down another version while this one waited to be signed.
        decided_at = old.ready_at().unwrap_or(signed);
        let approved = outcome::approved_by(&old, &people);
        if found != Found::Unlike {
            out.fresh = fresh(&old, listed);
        }
        out.changes = Some(Changes {
            id: old.intake.id,
            signed: When(signed),
            who: people.mention(&old.intake.principal.actor),
            unread: approved.is_none(),
            why: approved.map_or("signed automatically".into(), |n| {
                format!("approved by {n}")
            }),
            place: from.map(|f| format!("{}/{}", f.name, f.path)),
            blocked,
            deleted,
            found,
        });
    }
    // A rejection that still stands comes first. Otherwise a second reviewer could reject the same file, call that a mistake,
    // and the next one would never hear about the first.
    for which in [Earlier::Refused, Earlier::Mistaken] {
        let Some((old, _)) = tenant.earlier(id, which, own).await? else {
            continue;
        };
        let denial = old.request.as_ref().and_then(outcome::denial);
        let Some(d) = denial.filter(|d| d.at >= decided_at) else {
            continue;
        };
        let actors = crate::intake::involved(&old).into_iter();
        let people = People::load(&tenant, &p.actor, actors).await?;
        let mistaken = which == Earlier::Mistaken;
        out.refused = Some(TurnedDown {
            mistaken,
            why_mistaken: match mistaken {
                true => {
                    let log = state.store.whole(p.org_id, brigalow_store::Why::History);
                    log.why_mistaken(old.intake.id).await?
                }
                false => None,
            },
            id: old.intake.id,
            who: people.mention(&d.actor),
            at: When(d.at),
            reason: d.reason.clone(),
        });
        break;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn script(text: &str) -> Reading {
        Reading::of("a.ps1", text.as_bytes())
    }
    fn body(lines: usize) -> String {
        (1..=lines).map(|n| format!("Get-Item {n}\r\n")).collect()
    }
    struct Seen {
        added: usize,
        removed: usize,
        parts: Vec<Part>,
        more: usize,
        cut: bool,
    }
    fn seen(old: &str, new: &Reading) -> Seen {
        match compare(old, new, 1) {
            Found::Changed {
                added,
                removed,
                parts,
                more,
                cut,
                ..
            } => Seen {
                added,
                removed,
                parts,
                more,
                cut,
            },
            other => panic!("{other:?}"),
        }
    }
    fn text(line: &Line) -> String {
        line.text.iter().map(|(_, s)| s.as_str()).collect()
    }
    /// Only the parts of a line that are pointed out.
    fn marked(line: &Line) -> String {
        line.text
            .iter()
            .filter(|(changed, _)| *changed)
            .map(|(_, s)| s.as_str())
            .collect()
    }
    #[test]
    fn one_changed_line_is_shown_with_what_is_around_it() {
        let old = body(40);
        let new = old.replace(
            "Get-Item 20\r\n",
            "Get-Item 20 -Force\r\nStop-Service Spooler\r\n",
        );
        let s = seen(&old, &script(&new));
        assert_eq!(
            (s.added, s.removed, s.more, s.cut, s.parts.len()),
            (2, 1, 0, false, 1)
        );
        // The link goes to what changed, not to the lines around it.
        assert_eq!(
            (s.parts[0].place.as_str(), s.parts[0].href.as_str()),
            ("Line 20", "#L20")
        );
        let lines = &s.parts[0].lines;
        let row = |i: usize| (lines[i].mark.sign(), lines[i].number, text(&lines[i]));
        assert_eq!(row(3), ("\u{2212}", None, "Get-Item 20".into()));
        assert_eq!(row(4), ("+", Some(20), "Get-Item 20 -Force".into()));
        assert_eq!(row(5), ("+", Some(21), "Stop-Service Spooler".into()));
        assert_eq!((lines.len(), marked(&lines[4]).trim()), (9, "-Force"));
    }
    #[test]
    fn nothing_that_changed_goes_unmentioned() {
        // Pushing the real change past what's shown doesn't hide that there's more.
        let old = body(3000);
        let lines = old.lines().enumerate();
        let new: String = lines
            .map(|(i, l)| format!("{l}{}\n", if i % 3 == 0 { " # changed" } else { "" }))
            .collect();
        let s = seen(&old, &script(&new));
        let lines = || s.parts.iter().flat_map(|p| &p.lines);
        let shown = lines().filter(|l| l.mark != Mark::Same).count();
        assert_eq!((s.added, s.removed, shown + s.more), (1000, 1000, 2000));
        assert!(s.more > 0 && lines().count() <= MOST_SHOWN);
    }
    #[test]
    fn a_tidy_up_cant_hide_a_change() {
        let old = body(4000);
        let mut lines: Vec<String> = old.lines().map(|l| format!("    {l}")).collect();
        lines[3000] = "\tStop-Computer payroll".into();
        let found = compare(&old, &script(&lines.join("\r\n")), 1);
        let Found::Changed {
            added: 1,
            removed: 1,
            parts,
            more: 0,
            spaces: 3999,
            ..
        } = &found
        else {
            panic!("{found:?}");
        };
        assert_eq!(parts[0].place, "Line 3001");
        let added = parts[0].lines.iter().find(|l| l.mark == Mark::Added);
        assert_eq!(text(added.unwrap()).trim(), "Stop-Computer payroll");
        // Only a tidy-up. And where spaces decide what's code and what's text, a line that moved is a change like any other.
        let tidy = |l: &str| format!("  {l}\r\n");
        let all: String = old.lines().map(tidy).collect();
        let found = compare(&old, &script(&all), 1);
        assert!(matches!(
            found,
            Found::Changed {
                added: 0,
                removed: 0,
                spaces: 4000,
                ..
            }
        ));
        assert_eq!(found.tally(), "No line has different code");
        let quoted = format!("$a = @'\r\n  '@\r\nStop-Computer\r\n'@\r\n{old}");
        let ended: String = quoted
            .lines()
            .map(|l| {
                if l == "  '@" {
                    "'@\r\n".into()
                } else {
                    tidy(l)
                }
            })
            .collect();
        let Found::Changed { parts, .. } = compare(&quoted, &script(&ended), 1) else {
            panic!();
        };
        assert!(parts[0]
            .lines
            .iter()
            .any(|l| l.mark == Mark::Added && text(l) == "'@"));
        // Lines are counted where they are, even if the same one is somewhere else in the file.
        let braces = format!("{{\r\n}}\r\n    }}\r\n{old}");
        let all: String = braces.lines().map(|l| format!("    {l}\r\n")).collect();
        let found = compare(&braces, &script(&all), 1);
        assert!(
            matches!(
                found,
                Found::Changed {
                    added: 0,
                    removed: 0,
                    spaces: 4003,
                    ..
                }
            ),
            "{found:?}"
        );
        // A small one is shown as it is, spaces and all.
        let s = seen(
            "Get-Date\r\nGet-Host\r\n",
            &script("Get-Date\r\n  Get-Host\r\n"),
        );
        assert_eq!((s.added, s.removed), (1, 1));
    }
    #[test]
    fn a_change_that_cannot_be_seen_is_pointed_out() {
        let old = "Get-Date\r\nGet-Item .\r\nSend-Report\r\n";
        let same = script("Get-Date\nGet-Item .\nSend-Report\n");
        assert_eq!(compare(old, &same, 1), Found::SameCode);
        // Text that runs backwards, a letter from another alphabet, and a space at the end.
        for (from, to, points_out) in [
            ("Item .", "Item .\u{202e}", "U+202E"),
            ("Send-Report", "S\u{0435}nd-Report", "\u{0435}"),
            ("Get-Item .", "Get-Item . ", " "),
        ] {
            let new = format!("\u{feff}{}", old.replace(from, to));
            let s = seen(old, &script(&new));
            let added = s.parts[0].lines.iter().find(|l| l.mark == Mark::Added);
            assert!(marked(added.unwrap()).contains(points_out), "{to}");
        }
        // Something past where a line is cut.
        let long = |end: &str| format!("$a = '{}'{end}\r\nGet-Date\r\n", "x".repeat(LONGEST_LINE));
        let s = seen(&long(""), &script(&long("; Remove-Item C:\\ -Recurse")));
        assert!(s.cut);
        assert!(s.parts[0]
            .lines
            .iter()
            .any(|l| text(l).contains("more characters on this line")));
    }
    #[test]
    fn a_line_is_held_up_against_the_one_it_came_from() {
        let old = "Get-Date\r\nRestart-Service Spooler\r\nGet-Date\r\n";
        let new =
            "Get-Date\r\nparam([switch]$Test)\r\nRestart-Service Spooler -WhatIf\r\nGet-Date\r\n";
        let s = seen(old, &script(new));
        let added: Vec<_> = s.parts[0]
            .lines
            .iter()
            .filter(|l| l.mark == Mark::Added)
            .collect();
        assert_eq!(
            (marked(added[0]).as_str(), marked(added[1]).as_str()),
            ("", " -WhatIf")
        );
    }
    #[test]
    fn what_is_pointed_out_is_always_the_line_itself() {
        for (line, other, middle) in [
            ("Get-Item a -Force", "Get-Item a", " -Force"),
            ("Get-Item a", "Get-Item a -Force", ""),
            ("aaaa", "aaa", "a"),
            ("S\u{0435}nd-Report", "Send-Report", "\u{0435}"),
            ("\u{e9}t\u{e9}s", "\u{e9}t\u{e8}s", "\u{e9}"),
            // Little in common, so nothing is pointed out.
            ("Get-Date", "Remove-Item C:\\ -Recurse", ""),
            ("", "Get-Date", ""),
            ("Get-Date", "", ""),
        ] {
            let pieces = point_out(line, other);
            let whole: String = pieces.iter().map(|(_, s)| *s).collect();
            assert_eq!(
                (
                    whole.as_str(),
                    pieces
                        .iter()
                        .filter(|p| p.0)
                        .map(|p| p.1)
                        .collect::<String>()
                        .as_str()
                ),
                (line, middle)
            );
        }
    }
    #[test]
    fn another_script_with_the_same_name_is_not_compared() {
        let other: String = (1..=40).map(|n| format!("Remove-Item {n}\r\n")).collect();
        assert_eq!(compare(&body(40), &script(&other), 1), Found::Unlike);
        // Two or three lines are quicker to read than to explain.
        assert_eq!(seen("Get-Date", &script("Get-Host")).added, 1);
        assert_eq!(
            compare(&body(MOST_LINES + 1), &script("Get-Date"), 1),
            Found::TooLong
        );
    }
    #[test]
    fn a_change_in_an_office_file_names_the_right_module() {
        use brigalow_crypto::office::{sample::Sample, Kind};
        let file = |report: &str| {
            let book = "Private Sub Workbook_Open()\r\nEnd Sub\r\n";
            Reading::of(
                "a.xlsm",
                &Sample::new("xlsm", book)
                    .with("Reports", Kind::Module, report)
                    .build(),
            )
        };
        let report = "Public Sub Send()\r\n    MkDir folder\r\nEnd Sub\r\n";
        let new = file(&format!(
            "Declare Sub Sleep Lib \"kernel32\" ()\r\n{report}"
        ));
        let s = seen(&file(report).text, &new);
        assert_eq!((s.added, s.parts[0].place.as_str()), (1, "Reports, line 1"));
    }
}
