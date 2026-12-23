//! One way in for everything the portal signs. The file's name says which kind it is.
use crate::{authenticode, office, Result};
use brigalow_core::intake::is_macro;

/// Whether this file could be signed, and if not, what the person who uploaded it should do.
pub fn check(name: &str, content: &[u8]) -> std::result::Result<(), String> {
    if is_macro(name) {
        office::check(name, content).map_err(|e| e.to_string())
    } else {
        authenticode::check(content).map_err(|e| e.to_string())
    }
}
/// The code a reviewer reads. For an Office file it's the macros, with a heading for each module.
pub fn source(name: &str, content: &[u8]) -> Option<String> {
    if is_macro(name) {
        office::inspect(name, content).ok().map(|l| l.text)
    } else {
        authenticode::source(content)
    }
}
/// The only value the signing key ever sees for this file.
pub fn digest(name: &str, content: &[u8]) -> Result<[u8; 32]> {
    if is_macro(name) {
        office::digest(name, content)
    } else {
        authenticode::digest(content)
    }
}
/// The signed file. Refuses any signature that doesn't verify for this one.
pub fn embed(
    name: &str,
    content: &[u8],
    chain: &[Vec<u8>],
    signature: &[u8],
    timestamp: Option<&[u8]>,
) -> Result<Vec<u8>> {
    if is_macro(name) {
        office::embed(name, content, chain, signature, timestamp)
    } else {
        authenticode::embed(content, chain, signature, timestamp)
    }
}
