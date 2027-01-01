//! The tests that look for leaks, between two organisations. `teams.rs` has the same ones between two teams in one.
#![allow(
    clippy::duplicate_mod,
    reason = "the same tests run for two teams and for two organisations"
)]
use super::*;

/// Whether both teams are in one organisation, each with a project.
pub(crate) const TOGETHER: bool = false;

#[path = "leaves.rs"]
mod leaves;
#[path = "sites.rs"]
mod sites;
#[path = "tables.rs"]
mod tables;
#[path = "walk.rs"]
mod walk;
