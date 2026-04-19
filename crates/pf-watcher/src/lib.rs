//! pf-watcher — event-driven investigator.
//!
//! Watches the Azure Activity Log for operations matching user-defined
//! trigger patterns and, for every match, spawns `powderfinger investigate
//! run` against the relevant subscription with a caller-selected investigation
//! pattern.
//!
//! ## Execution modes
//!
//! The Activity Log source is abstracted behind the [`az::ActivityLogSource`]
//! trait. Two implementations are shipped:
//!
//! * [`az::AzCliSource`] — the default. Shells out to `az monitor
//!   activity-log list --query ...`. This is the primary path because the
//!   Azure SDK for Rust (`azure_core` / `azure_identity` / `azure_mgmt_*`)
//!   is not currently vendored in this workspace. See
//!   `docs/howto/event-driven-investigation.md` for details.
//! * [`az::StaticSource`] — deterministic fixture source used by the
//!   integration tests and by CLI `--once` smoke runs.
//!
//! If/when the azure-sdk crates are added to the workspace, a new
//! `AzureSdkSource` can be added without changing the watcher loop — it
//! only depends on the trait.

pub mod az;
pub mod config;
pub mod continuous;
pub mod dispatch;
pub mod watcher;

pub use az::{ActivityLogEvent, ActivityLogSource, AzCliSource, StaticSource};
pub use config::{TriggerPattern, WatchConfig, WatchConfigError};
pub use continuous::{
    ContinuousConfig, ContinuousError, ContinuousValidator, DeltaReport, InvestigationRunner,
    SnapshotStore, ValidationFinding, ValidationSnapshot,
};
pub use dispatch::{Dispatcher, ProcessDispatcher, RecordedDispatch, RecordingDispatcher};
pub use watcher::{WatchOutcome, Watcher, WatcherError};
