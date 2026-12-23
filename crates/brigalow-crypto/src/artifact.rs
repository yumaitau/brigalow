//! One way in for everything the portal signs. The file's name says which kind it is.
use crate::{authenticode, office, program, Result};
use brigalow_core::intake::{kind, Kind};

/// Whether this file could be signed, and if not, what the person who uploaded it should do.
pub fn check(name: &str, content: &[u8]) -> std::result::Result<(), String> {
    match kind(name) {
        Kind::Script => authenticode::check(content).map_err(|e| e.to_string()),
        Kind::Macros => office::check(name, content).map_err(|e| e.to_string()),
        Kind::Program => program::check(name, content).map_err(|e| e.to_string()),
    }
}
/// What a reviewer reads. An Office file has a heading for each module, and an installer one for each part.
pub fn source(name: &str, content: &[u8]) -> Option<String> {
    match kind(name) {
        Kind::Script => authenticode::source(content),
        Kind::Macros => office::inspect(name, content).ok().map(|l| l.text),
        Kind::Program => program::inspect(name, content).ok().map(|l| l.text),
    }
}
/// The only value the signing key ever sees for this file.
pub fn digest(name: &str, content: &[u8]) -> Result<[u8; 32]> {
    match kind(name) {
        Kind::Script => authenticode::digest(content),
        Kind::Macros => office::digest(name, content),
        Kind::Program => program::digest(name, content),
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
    match kind(name) {
        Kind::Script => authenticode::embed(content, chain, signature, timestamp),
        Kind::Macros => office::embed(name, content, chain, signature, timestamp),
        Kind::Program => program::embed(name, content, chain, signature, timestamp),
    }
}
