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
            | '\u{180e}'
            | '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{2069}'
            | '\u{3164}'
            | '\u{feff}'
            | '\u{ffa0}'
            | '\u{e0000}'..='\u{e007f}'
    )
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
        ] {
            assert!(disguises(c), "expected U+{:04X} to be flagged", c as u32);
        }
        for c in ['a', 'Z', '0', ' ', '-', '_', '\n', 'é', '中'] {
            assert!(!disguises(c), "unexpectedly flagged U+{:04X}", c as u32);
        }
    }
}
