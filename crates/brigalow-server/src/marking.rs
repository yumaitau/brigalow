//! The protective marking that an Australian Government organisation chooses for everything in Brigalow. Nothing is marked
//! unless somebody chooses one. Brigalow never guesses, and a marking here doesn't mean that it's approved for that level.
use serde::Deserialize;
use std::borrow::Cow;

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub marking: Option<Marking>,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Marking {
    Unofficial,
    Official,
    OfficialSensitive,
    Protected,
}
impl Marking {
    /// Written the way the Protective Security Policy Framework writes it.
    pub fn words(self) -> &'static str {
        match self {
            Self::Unofficial => "UNOFFICIAL",
            Self::Official => "OFFICIAL",
            Self::OfficialSensitive => "OFFICIAL: Sensitive",
            Self::Protected => "PROTECTED",
        }
    }
    /// For the styles, which put it on every printed page.
    pub fn name(self) -> &'static str {
        match self {
            Self::Unofficial => "unofficial",
            Self::Official => "official",
            Self::OfficialSensitive => "official-sensitive",
            Self::Protected => "protected",
        }
    }
}
/// Adds a last column to whole rows of a spreadsheet. The first rows of a file have its headings at the top. A cell can have
/// lines of its own, so only the end of a row counts.
pub(crate) fn rows(text: String, marking: Option<Marking>, headings: bool) -> String {
    let Some(marking) = marking else {
        return text;
    };
    let mut out = String::with_capacity(text.len() + 64);
    let (mut quoted, mut first) = (false, headings);
    for (i, c) in text.char_indices() {
        quoted ^= c == '"';
        if !quoted && text[i..].starts_with("\r\n") {
            let cell = match std::mem::take(&mut first) {
                true => "Protective marking",
                false => marking.words(),
            };
            out += &format!(",\"{cell}\"");
        }
        out.push(c);
    }
    out
}
/// The same, for headings that never change.
pub(crate) fn headings(text: &'static str, marking: Option<Marking>) -> Cow<'static, str> {
    match marking {
        None => text.into(),
        Some(_) => rows(text.into(), marking, true).into(),
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_row_says_it_and_nothing_else_changes() {
        let text = "\u{feff}\"File\",\"Why\"\r\n\"a.ps1\",\"Says \"\"no\"\",\r\nthen stops\"\r\n\"b.ps1\",\"\"\r\n";
        let marked = rows(text.into(), Some(Marking::OfficialSensitive), true);
        assert_eq!(
            marked,
            "\u{feff}\"File\",\"Why\",\"Protective marking\"\r\n\"a.ps1\",\"Says \"\"no\"\",\r\nthen stops\",\"OFFICIAL: Sensitive\"\r\n\"b.ps1\",\"\",\"OFFICIAL: Sensitive\"\r\n"
        );
        assert_eq!(rows(text.into(), None, true), text);
        assert_eq!(headings("A,B\r\n", None), "A,B\r\n");
        assert_eq!(
            headings("A,B\r\n", Some(Marking::Protected)),
            "A,B,\"Protective marking\"\r\n"
        );
    }
    #[test]
    fn the_styles_print_each_one() {
        let css = include_str!("../static/app.css");
        for m in [
            Marking::Unofficial,
            Marking::Official,
            Marking::OfficialSensitive,
            Marking::Protected,
        ] {
            let (name, words) = (m.name(), m.words());
            assert!(
                css.contains(&format!("[data-marking=\"{name}\"]")),
                "{name}"
            );
            let (_, page) = css.split_once(&format!("@page {name} {{")).unwrap();
            let page = page.split_once("\n}").unwrap().0;
            assert_eq!(page.matches(&format!("\"{words}\"")).count(), 2, "{name}");
        }
    }
    #[test]
    fn only_the_four_markings_are_accepted() {
        let read =
            |text: &str| toml::from_str::<Config>(text).map(|c| c.marking.map(Marking::words));
        for (name, words) in [
            ("unofficial", "UNOFFICIAL"),
            ("official", "OFFICIAL"),
            ("official-sensitive", "OFFICIAL: Sensitive"),
            ("protected", "PROTECTED"),
        ] {
            let found = read(&format!("marking = \"{name}\"")).unwrap();
            assert_eq!(found, Some(words));
        }
        assert_eq!(read("").unwrap(), None);
        for wrong in [
            "marking = \"secret\"",
            "marking = \"OFFICIAL\"",
            "markings = \"official\"",
        ] {
            assert!(read(wrong).is_err(), "{wrong}");
        }
    }
}
