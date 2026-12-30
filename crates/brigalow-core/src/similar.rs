//! Whether one piece of code has everything another one has. It's only there to jog a reviewer's memory: anyone who wants to
//! get past it can rewrite a line, so nothing is ever let through because of it.
use std::collections::HashSet;

/// Lines of code, without what doesn't change what they do: spaces, capitals and comments.
pub struct Code(HashSet<String>);
impl Code {
    pub fn of_script(text: &str) -> Self {
        // Help at the top of a script is a comment too, over many lines.
        let mut left = String::with_capacity(text.len());
        let mut rest = text;
        while let Some((before, after)) = rest.split_once("<#") {
            left.push_str(before);
            rest = after.split_once("#>").map_or("", |(_, code)| code);
        }
        left.push_str(rest);
        Self::of(&left, '#')
    }
    pub fn of_macros(text: &str) -> Self {
        Self::of(text, '\'')
    }
    fn of(text: &str, comment: char) -> Self {
        let line = |l: &str| {
            let l = l.trim();
            if l.starts_with(comment) {
                return None;
            }
            let end = l.find([' ', '\t']).map_or(l.len(), |_| {
                let mut before = ' ';
                let at = l.char_indices().find(|(_, c)| {
                    let found = *c == comment && before.is_whitespace();
                    before = *c;
                    found
                });
                at.map_or(l.len(), |(at, _)| at)
            });
            let kept = l[..end].chars().filter(|c| !c.is_whitespace());
            let kept: String = kept.flat_map(char::to_lowercase).collect();
            // Brackets on their own are in everything.
            kept.chars().any(char::is_alphanumeric).then_some(kept)
        };
        Self(text.lines().filter_map(line).collect())
    }
    /// Whether every line of code in `old` is in this too. One or two ordinary lines turn up in unrelated scripts, so then
    /// this can't have much else in it.
    pub fn has_all_of(&self, old: &Self) -> bool {
        let (new, old) = (&self.0, &old.0);
        !old.is_empty() && old.is_subset(new) && (old.len() > 2 || new.len() <= old.len() * 2)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn has_all_of(new: &str, old: &str) -> bool {
        Code::of_script(new).has_all_of(&Code::of_script(old))
    }
    #[test]
    fn small_changes_dont_hide_the_same_code() {
        let old = "<#\n.SYNOPSIS\nTidies up\n#>\nRestart-Service Backup\r\nRemove-Item C:\\Old -Recurse\r\n'C:\\x' | Remove-Item\n";
        let code =
            "Restart-Service Backup\r\nRemove-Item C:\\Old -Recurse\r\n'C:\\x' | Remove-Item\n";
        for new in [
            old.to_string(),
            format!("{old}\r\n"),
            old.replace("Tidies up", "Approved by IT"),
            format!("# All approved\r\n{code}"),
            "restart-service  backup # quick\nremove-item c:\\old   -Recurse\n'c:\\x'|remove-item"
                .into(),
            format!("Get-Date\r\n{code}Get-Host\r\n"),
        ] {
            assert!(has_all_of(&new, old), "{new}");
        }
        assert!(!has_all_of(
            "Restart-Service Backup\r\nRemove-Item C:\\Old -Recurse\r\n",
            old
        ));
        assert!(
            !has_all_of("", old)
                && !has_all_of(old, "")
                && !has_all_of(old, "# x\n{\n}\n<# never ends")
        );
    }
    #[test]
    fn one_ordinary_line_isnt_enough() {
        let long: String = (0..9).map(|n| format!("Get-Item {n}\n")).collect();
        assert!(!has_all_of(&format!("{long}Get-Date\n"), "Get-Date\n"));
        assert!(has_all_of("Get-Date\nGet-Host\n", "Get-Date\n"));
        // But three together are, however much is around them.
        assert!(has_all_of(&format!("{long}a\nb\nc\n"), "a\nb\nc\n"));
    }
    #[test]
    fn macros_have_their_own_comments() {
        let old = "Sub A()\nShell \"x\" ' runs it\nEnd Sub\n";
        let new = Code::of_macros("' fine\nSub A()\nShell \"x\"\nEnd Sub\n");
        assert!(new.has_all_of(&Code::of_macros(old)));
    }
}
