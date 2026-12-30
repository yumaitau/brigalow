//! Rules for text that people read before they trust something.

/// Characters that can hide text or change the order it appears in. Some count as letters, so they can be part of a name.
pub fn disguises(c: char) -> bool {
    matches!(
        c,
        '\u{00ad}'
            | '\u{034f}'
            | '\u{061c}'
            | '\u{115f}'
            | '\u{1160}'
            | '\u{17b4}'
            | '\u{17b5}'
            | '\u{180b}'..='\u{180f}'
            | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}'
            // A letter of Braille with no dots.
            | '\u{2800}'
            | '\u{3164}'
            // These pick how the character before them is drawn. Anywhere else they can hold a whole hidden message.
            | '\u{fe00}'..='\u{fe0f}'
            | '\u{feff}'
            | '\u{ffa0}'
            | '\u{fff0}'..='\u{fffb}'
            | '\u{13430}'..='\u{13455}'
            | '\u{16fe4}'
            | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d159}'
            | '\u{1d173}'..='\u{1d17a}'
            | '\u{e0000}'..='\u{e0fff}'
    )
}
/// Blanks that look like an ordinary space and aren't one. They belong in some people's names, but code hardly ever has
/// them, and a row of different ones can hold a message.
pub fn odd_space(c: char) -> bool {
    matches!(
        c,
        '\u{a0}' | '\u{1680}' | '\u{2000}'..='\u{200a}' | '\u{202f}' | '\u{205f}' | '\u{3000}'
    )
}
/// Whether `c` only says to draw the symbol before it as a picture, or as text, as in most emoji. `analyse.ps1` has the
/// same rule. Everything counted as a symbol can be seen: after a blank, these could hold a hidden message.
pub fn styles_a_symbol(before: Option<char>, c: char, after: Option<char>) -> bool {
    let symbol = |b| {
        matches!(
            b,
            '\u{a9}' | '\u{ae}' | '\u{203c}' | '\u{2049}' | '\u{2122}' | '\u{2139}' | '\u{2190}'..='\u{21ff}'
                | '\u{2300}'..='\u{23ff}' | '\u{2460}'..='\u{24ff}' | '\u{25a0}'..='\u{27bf}'
                | '\u{2900}'..='\u{297f}' | '\u{2b00}'..='\u{2bff}' | '\u{3030}' | '\u{303d}' | '\u{3297}'
                | '\u{3299}' | '\u{1f000}'..='\u{1fbff}'
        )
    };
    let key =
        |b| matches!(b, '0'..='9' | '#' | '*') && c == '\u{fe0f}' && after == Some('\u{20e3}');
    matches!(c, '\u{fe0e}' | '\u{fe0f}') && before.is_some_and(|b| symbol(b) || key(b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catches_bidi_and_invisible_disguise_characters() {
        for c in [
            '\u{00ad}',
            '\u{034f}',
            '\u{061c}',
            '\u{180e}',
            '\u{200b}',
            '\u{200e}',
            '\u{200f}',
            '\u{202a}',
            '\u{202e}',
            '\u{2060}',
            '\u{2066}',
            '\u{2069}',
            '\u{feff}',
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{e0041}',
            '\u{17b4}',
            '\u{180b}',
            '\u{2028}',
            '\u{206a}',
            '\u{2800}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{fff9}',
            '\u{1bca0}',
            '\u{1d173}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            assert!(disguises(c), "expected U+{:04X} to be flagged", c as u32);
        }
        for c in ['a', 'Z', '0', ' ', '-', '_', '\n', 'é', '中'] {
            assert!(!disguises(c), "unexpectedly flagged U+{:04X}", c as u32);
        }
    }
    #[test]
    fn a_space_from_another_alphabet_is_odd_but_not_a_disguise() {
        for c in ['\u{a0}', '\u{2003}', '\u{202f}', '\u{3000}'] {
            assert!(odd_space(c) && !disguises(c), "U+{:04X}", c as u32);
        }
        assert!(![' ', '\t', 'a', '\u{2010}'].into_iter().any(odd_space));
    }
    #[test]
    fn a_style_mark_is_ordinary_only_straight_after_a_symbol() {
        let ordinary = |text: &str| {
            let c: Vec<char> = text.chars().collect();
            let at = c.iter().position(|c| matches!(c, '\u{fe00}'..='\u{fe0f}'));
            let at = at.unwrap();
            styles_a_symbol(
                at.checked_sub(1).map(|i| c[i]),
                c[at],
                c.get(at + 1).copied(),
            )
        };
        for good in [
            "\u{26a0}\u{fe0f}",
            "\u{1f5a8}\u{fe0f}",
            "1\u{fe0f}\u{20e3}",
            "\u{a9}\u{fe0e}",
        ] {
            assert!(ordinary(good), "{good:?}");
        }
        for bad in [
            "\u{fe0f}",
            "'\u{fe0f}",
            "a\u{fe00}",
            "1\u{fe0f}",
            "1\u{fe01}\u{20e3}",
            "\u{2800}\u{fe0f}",
            " \u{fe0f}",
            "\u{3000}\u{fe0f}",
            "\u{205f}\u{fe0e}",
            "\u{26a0}\u{fe03}",
            "\u{2500}\u{fe0f}",
            "\u{20000}\u{fe00}",
        ] {
            assert!(!ordinary(bad), "{bad:?}");
        }
        // Only the first one after a symbol.
        assert!(!styles_a_symbol(Some('\u{fe0f}'), '\u{fe0f}', None));
        assert!(!styles_a_symbol(Some('\u{26a0}'), '\u{200b}', None));
    }
}
