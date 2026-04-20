//! The main watcher loop.

use std::sync::Arc;

use chrono::{DateTime, Utc};
use thiserror::Error;
use tokio::time::sleep;
use tracing::{info, warn};

use crate::az::{ActivityLogSource, SourceError};
use crate::config::WatchConfig;
use crate::dispatch::{DispatchError, Dispatcher};

/// Summary returned by [`Watcher::run_once`] / [`Watcher::run`].
#[derive(Debug, Default, Clone)]
pub struct WatchOutcome {
    /// Total events observed across all patterns.
    pub matches: usize,
    /// Total investigations dispatched (matches − already-seen duplicates).
    pub dispatches: usize,
}

#[derive(Debug, Error)]
pub enum WatcherError {
    #[error("activity-log source error: {0}")]
    Source(#[from] SourceError),

    #[error("dispatch error: {0}")]
    Dispatch(#[from] DispatchError),
}

/// Orchestrates the poll → match → dispatch loop.
pub struct Watcher {
    cfg: WatchConfig,
    source: Arc<dyn ActivityLogSource>,
    dispatcher: Arc<dyn Dispatcher>,
    // Per-pattern "last seen event timestamp" so we don't redeliver.
    cursors: Vec<Option<DateTime<Utc>>>,
    // Dedup: correlation ids we've already dispatched on (bounded).
    seen: Vec<String>,
}

impl Watcher {
    pub fn new(
        cfg: WatchConfig,
        source: Arc<dyn ActivityLogSource>,
        dispatcher: Arc<dyn Dispatcher>,
    ) -> Self {
        let cursors = vec![None; cfg.patterns.len()];
        Self {
            cfg,
            source,
            dispatcher,
            cursors,
            seen: Vec::new(),
        }
    }

    /// Run a single poll pass over all configured patterns.
    pub async fn run_once(&mut self) -> Result<WatchOutcome, WatcherError> {
        let mut outcome = WatchOutcome::default();
        for (idx, pattern) in self.cfg.patterns.clone().iter().enumerate() {
            let since = self.cursors[idx];
            let events = self
                .source
                .fetch(&self.cfg.subscription, &pattern.activity_log_query, since)
                .await?;
            outcome.matches += events.len();
            for ev in events {
                if let Some(id) = &ev.correlation_id {
                    if self.seen.contains(id) {
                        continue;
                    }
                    self.seen.push(id.clone());
                    if self.seen.len() > self.cfg.dedup_cap {
                        self.seen.drain(0..self.seen.len() - self.cfg.dedup_cap);
                    }
                }

                info!(
                    pattern = %pattern.name,
                    op = %ev.operation_name,
                    "activity-log match"
                );

                match self
                    .dispatcher
                    .dispatch(&self.cfg.tenant, &self.cfg.subscription, pattern, &ev)
                    .await
                {
                    Ok(()) => outcome.dispatches += 1,
                    Err(e) => warn!(error = %e, "investigation dispatch failed"),
                }

                if let Some(ts) = ev.event_timestamp {
                    let cur = self.cursors[idx];
                    if cur.map(|c| ts > c).unwrap_or(true) {
                        self.cursors[idx] = Some(ts);
                    }
                }
            }
        }
        Ok(outcome)
    }

    /// Run until at least one investigation is dispatched, then return.
    ///
    /// Intended for CLI `--once` and integration tests.
    pub async fn run_until_first_dispatch(&mut self) -> Result<WatchOutcome, WatcherError> {
        let mut total = WatchOutcome::default();
        loop {
            let round = self.run_once().await?;
            total.matches += round.matches;
            total.dispatches += round.dispatches;
            if total.dispatches > 0 {
                return Ok(total);
            }
            sleep(self.cfg.poll_interval).await;
        }
    }

    /// Run forever (well, until cancelled).
    pub async fn run(&mut self) -> Result<(), WatcherError> {
        loop {
            if let Err(e) = self.run_once().await {
                warn!(error = %e, "watcher poll failed");
            }
            sleep(self.cfg.poll_interval).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::az::{ActivityLogEvent, StaticSource};
    use crate::config::TriggerPattern;
    use crate::dispatch::RecordingDispatcher;
    use std::time::Duration;

    fn cfg_with(patterns: Vec<TriggerPattern>) -> WatchConfig {
        WatchConfig {
            subscription: "sub".into(),
            tenant: "tenant".into(),
            patterns,
            poll_interval: Duration::from_millis(1),
            dedup_cap: 1024,
        }
    }

    #[tokio::test]
    async fn dispatches_on_match() {
        let cfg = cfg_with(vec![TriggerPattern {
            name: "kv".into(),
            activity_log_query: "Microsoft.KeyVault/vaults/secrets/getSecret/action".into(),
            investigation_pattern: "kv-exfil-debate".into(),
        }]);
        let src = Arc::new(StaticSource::new(vec![ActivityLogEvent {
            operation_name: "Microsoft.KeyVault/vaults/secrets/getSecret/action".into(),
            event_timestamp: None,
            resource_id: None,
            caller: Some("mallory@bad.example".into()),
            correlation_id: Some("corr-1".into()),
        }]));
        let disp = Arc::new(RecordingDispatcher::new());
        let mut w = Watcher::new(cfg, src, disp.clone());
        let out = w.run_once().await.unwrap();
        assert_eq!(out.matches, 1);
        assert_eq!(out.dispatches, 1);
        assert_eq!(disp.calls().len(), 1);
        assert_eq!(disp.calls()[0].investigation_pattern, "kv-exfil-debate");
    }

    #[tokio::test]
    async fn dedupes_by_correlation_id() {
        let cfg = cfg_with(vec![TriggerPattern {
            name: "kv".into(),
            activity_log_query: "op1".into(),
            investigation_pattern: "p".into(),
        }]);
        let ev = ActivityLogEvent {
            operation_name: "op1".into(),
            event_timestamp: None,
            resource_id: None,
            caller: None,
            correlation_id: Some("same".into()),
        };
        let src = Arc::new(StaticSource::new(vec![ev.clone(), ev]));
        let disp = Arc::new(RecordingDispatcher::new());
        let mut w = Watcher::new(cfg, src, disp.clone());
        let out = w.run_once().await.unwrap();
        assert_eq!(out.matches, 2);
        assert_eq!(out.dispatches, 1);
    }

    #[tokio::test]
    async fn no_patterns_no_dispatch() {
        let cfg = cfg_with(vec![TriggerPattern {
            name: "kv".into(),
            activity_log_query: "unrelated".into(),
            investigation_pattern: "p".into(),
        }]);
        let src = Arc::new(StaticSource::new(vec![ActivityLogEvent {
            operation_name: "something-else".into(),
            event_timestamp: None,
            resource_id: None,
            caller: None,
            correlation_id: None,
        }]));
        let disp = Arc::new(RecordingDispatcher::new());
        let mut w = Watcher::new(cfg, src, disp.clone());
        let out = w.run_once().await.unwrap();
        assert_eq!(out.matches, 0);
        assert_eq!(out.dispatches, 0);
    }
}
