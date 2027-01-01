//! The tests that look for leaks, between two teams in one organisation. Their people only have roles in their own project.
//! `organisations.rs` has the same tests between two organisations.
#![allow(
    clippy::duplicate_mod,
    reason = "the same tests run for two teams and for two organisations"
)]
use super::*;

/// Whether both teams are in one organisation, each with a project.
pub(crate) const TOGETHER: bool = true;

#[path = "leaves.rs"]
mod leaves;
#[path = "links.rs"]
mod links;
#[path = "mixed.rs"]
mod mixed;
#[path = "sites.rs"]
mod sites;
#[path = "tables.rs"]
mod tables;
#[path = "walk.rs"]
mod walk;
