pub mod client;
pub mod engine;
pub mod error;
pub mod rules;
pub mod types;

pub use client::{AzureMonitorClient, LogSource};
pub use engine::DetectionEngine;
pub use error::{RuntimeError, RuntimeResult};
pub use rules::DetectionRule;
pub use types::{
    ActivityLogEntry, Finding, GeoLocation, LogEntry, SignInLogEntry, SignInStatus, TimeRange,
};
