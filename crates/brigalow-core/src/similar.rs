//! Whether one piece of code has everything another one has. It's only there to jog a reviewer's memory: anyone who wants to
//! get past it can rewrite a line, so nothing is ever let through because of it.
use std::collections::HashSet;

/// Lines of code, without what doesn't change what they do: spaces, capitals and comments.
pub struct Code(HashSet<String>);
impl Code {
    pub fn of(text: &str) -> Self {
        Self(code(text))
    }
    /// Whether every line of code in `old` is in this too. One or two ordinary lines turn up in unrelated scripts, so then
    /// this can't have much else in it.
    pub fn has_all_of(&self, old: &Self) -> bool {
        let (new, old) = (&self.0, &old.0);
        !old.is_empty() && old.is_subset(new) && (old.len() > 2 || new.len() <= old.len() * 2)
    }
}
fn code(text: &str) -> HashSet<String> {
    let line = |l: &str| {
        let l = l.trim();
        if l.starts_with(['#', '\'']) {
            return None;
        }
        let end = l.find(" #").unwrap_or(l.len());
        let kept = l[..end].chars().filter(|c| !c.is_whitespace());
        let kept: String = kept.flat_map(char::to_lowercase).collect();
        // Brackets on their own are in everything.
        kept.chars().any(char::is_alphanumeric).then_some(kept)
    };
    text.lines().filter_map(line).collect()
}
#[cfg(test)]
mod tests {
    use super::*;
    fn has_all_of(new: &str, old: &str) -> bool {
        Code::of(new).has_all_of(&Code::of(old))
    }
    #[test]
    fn small_changes_dont_hide_the_same_code() {
        let old = "Restart-Service Backup\r\nRemove-Item C:\\Old -Recurse\r\n";
        for new in [
            old.to_string(),
            format!("{old}\r\n"),
            format!("# All approved\r\n{old}"),
            "restart-service  backup # quick\nremove-item c:\\old   -Recurse".into(),
            format!("Get-Date\r\n{old}Get-Host\r\n"),
        ] {
            assert!(has_all_of(&new, old), "{new}");
        }
        assert!(!has_all_of("Restart-Service Backup\r\n", old));
        assert!(!has_all_of("", old) && !has_all_of(old, "") && !has_all_of(old, "# x\n{\n}\n"));
    }
    #[test]
    fn one_ordinary_line_isnt_enough() {
        let long: String = (0..9).map(|n| format!("Get-Item {n}\n")).collect();
        assert!(!has_all_of(&format!("{long}Get-Date\n"), "Get-Date\n"));
        assert!(has_all_of("Get-Date\nGet-Host\n", "Get-Date\n"));
        // But three together are, however much is around them.
        assert!(has_all_of(&format!("{long}a\nb\nc\n"), "a\nb\nc\n"));
    }
}
