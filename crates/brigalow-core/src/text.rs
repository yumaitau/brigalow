//! Rules for text that people read before they trust something.

/// Characters that can hide text or change the order it appears in.
pub fn disguises(c: char) -> bool {
    matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}')
}
