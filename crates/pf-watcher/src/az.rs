//! Activity Log source abstraction.
//!
//! The watcher does not depend directly on `az` or any Azure SDK — it
//! depends only on the [`ActivityLogSource`] trait. This keeps the main
//! loop testable (see `StaticSource`) and makes it straightforward to
//! swap in an `azure_core`-based implementation once those crates are
//! vendored in the workspace.

use std::process::Stdio;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::process::Command;
use tracing::debug;

/// A single Activity Log event (minimal projection).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ActivityLogEvent {
    #[serde(alias = "operationName", alias = "OperationName")]
    pub operation_name: String,

    #[serde(
        default,
        alias = "eventTimestamp",
        alias = "EventTimestamp",
        with = "chrono::serde::ts_seconds_option"
    )]
    pub event_timestamp: Option<DateTime<Utc>>,

    #[serde(default, alias = "resourceId", alias = "ResourceId")]
    pub resource_id: Option<String>,

    #[serde(default, alias = "caller", alias = "Caller")]
    pub caller: Option<String>,

    #[serde(default, alias = "correlationId", alias = "CorrelationId")]
    pub correlation_id: Option<String>,
}

#[derive(Debug, Error)]
pub enum SourceError {
    #[error("az CLI not available: {0}")]
    AzCliMissing(String),

    #[error("az CLI exited with status {status}: {stderr}")]
    AzCliFailed { status: i32, stderr: String },

    #[error("failed to parse az output as JSON: {0}")]
    ParseJson(#[source] serde_json::Error),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Abstract source of activity-log events matching a given query.
#[async_trait]
pub trait ActivityLogSource: Send + Sync {
    /// Fetch events matching `query` since `since` (exclusive).
    ///
    /// Implementations should return only events that are strictly newer
    /// than `since` so the watcher can deduplicate across polls.
    async fn fetch(
        &self,
        subscription: &str,
        query: &str,
        since: Option<DateTime<Utc>>,
    ) -> Result<Vec<ActivityLogEvent>, SourceError>;
}

/// Default source: shells out to `az monitor activity-log list`.
///
/// # Auth
/// Assumes the user has run `az login` (or has a service principal
/// configured via environment variables). This matches how the rest of
/// Powderfinger authenticates today.
pub struct AzCliSource {
    /// Override the binary for tests; defaults to `"az"`.
    pub az_binary: String,
}

impl Default for AzCliSource {
    fn default() -> Self {
        Self {
            az_binary: "az".into(),
        }
    }
}

#[async_trait]
impl ActivityLogSource for AzCliSource {
    async fn fetch(
        &self,
        subscription: &str,
        query: &str,
        since: Option<DateTime<Utc>>,
    ) -> Result<Vec<ActivityLogEvent>, SourceError> {
        let mut cmd = Command::new(&self.az_binary);
        cmd.arg("monitor")
            .arg("activity-log")
            .arg("list")
            .arg("--subscription")
            .arg(subscription)
            .arg("--filter")
            .arg(query)
            .arg("--output")
            .arg("json");
        if let Some(ts) = since {
            cmd.arg("--start-time").arg(ts.to_rfc3339());
        }
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());

        debug!(?cmd, "invoking az monitor activity-log list");
        let output = tokio::time::timeout(std::time::Duration::from_secs(120), cmd.output())
            .await
            .map_err(|_| SourceError::AzCliFailed {
                status: -1,
                stderr: "az monitor activity-log list timed out after 120s".into(),
            })?
            .map_err(|e| {
                if e.kind() == std::io::ErrorKind::NotFound {
                    SourceError::AzCliMissing(format!("{} not on PATH", self.az_binary))
                } else {
                    SourceError::Io(e)
                }
            })?;

        if !output.status.success() {
            return Err(SourceError::AzCliFailed {
                status: output.status.code().unwrap_or(-1),
                stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
            });
        }

        parse_az_json(&output.stdout)
    }
}

/// Parse the JSON array produced by `az monitor activity-log list`.
pub fn parse_az_json(bytes: &[u8]) -> Result<Vec<ActivityLogEvent>, SourceError> {
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    serde_json::from_slice::<Vec<ActivityLogEvent>>(bytes).map_err(SourceError::ParseJson)
}

/// Deterministic source used by integration tests and `--once` smoke runs.
///
/// Every call to `fetch` returns a clone of `events` filtered so that the
/// `operation_name` appears somewhere in the query string (very coarse —
/// tests should supply specific events).
#[derive(Default, Debug, Clone)]
pub struct StaticSource {
    pub events: Vec<ActivityLogEvent>,
}

impl StaticSource {
    pub fn new(events: Vec<ActivityLogEvent>) -> Self {
        Self { events }
    }
}

#[async_trait]
impl ActivityLogSource for StaticSource {
    async fn fetch(
        &self,
        _subscription: &str,
        query: &str,
        since: Option<DateTime<Utc>>,
    ) -> Result<Vec<ActivityLogEvent>, SourceError> {
        let mut out = Vec::new();
        for ev in &self.events {
            if query.contains(&ev.operation_name) || ev.operation_name.is_empty() {
                if let (Some(ts), Some(cutoff)) = (ev.event_timestamp, since)
                    && ts <= cutoff
                {
                    continue;
                }
                out.push(ev.clone());
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_az_json_empty() {
        assert!(parse_az_json(b"").unwrap().is_empty());
        assert!(parse_az_json(b"[]").unwrap().is_empty());
    }

    #[test]
    fn parse_az_json_camel_case() {
        let raw = br#"[
          {"operationName":"Microsoft.KeyVault/vaults/secrets/getSecret/action",
           "caller":"alice@example.com",
           "resourceId":"/subscriptions/s/.../secrets/apikey"}
        ]"#;
        let evts = parse_az_json(raw).unwrap();
        assert_eq!(evts.len(), 1);
        assert_eq!(
            evts[0].operation_name,
            "Microsoft.KeyVault/vaults/secrets/getSecret/action"
        );
        assert_eq!(evts[0].caller.as_deref(), Some("alice@example.com"));
    }

    #[tokio::test]
    async fn static_source_filters_by_query() {
        let src = StaticSource::new(vec![
            ActivityLogEvent {
                operation_name: "Microsoft.KeyVault/vaults/secrets/getSecret/action".into(),
                event_timestamp: None,
                resource_id: None,
                caller: None,
                correlation_id: None,
            },
            ActivityLogEvent {
                operation_name: "Microsoft.Storage/storageAccounts/listKeys/action".into(),
                event_timestamp: None,
                resource_id: None,
                caller: None,
                correlation_id: None,
            },
        ]);
        let hits = src
            .fetch(
                "sub",
                "OperationName eq 'Microsoft.KeyVault/vaults/secrets/getSecret/action'",
                None,
            )
            .await
            .unwrap();
        assert_eq!(hits.len(), 1);
    }

    #[tokio::test]
    async fn az_cli_missing_binary_reports_clearly() {
        let src = AzCliSource {
            az_binary: "definitely-not-az-xyz".into(),
        };
        let err = src.fetch("s", "q", None).await.unwrap_err();
        assert!(matches!(err, SourceError::AzCliMissing(_)), "{err:?}");
    }
}
