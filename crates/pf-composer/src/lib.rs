//! Killchain composition from individual weakness templates.

mod composer;
mod merger;

pub use composer::{CompositionError, KillchainComposer};
pub use merger::TemplateMerger;
