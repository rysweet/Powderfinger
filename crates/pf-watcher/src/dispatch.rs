//! Dispatch layer: runs `powderfinger investigate run ...` per match.

use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Mutex;

use async_trait::async_trait;
use thiserror::Error;
use tokio::process::Command;
use tracing::{info, warn};

use crate::az::ActivityLogEvent;
use crate::config::TriggerPattern;

#[derive(Debug, Error)]
pub enum DispatchError {
    #[error("failed to spawn investigate: {0}")]
    Spawn(#[source] std::io::Error),

    #[error("investigate exited with status {status}: {stderr}")]
    NonZero { status: i32, stderr: String },

    #[error("investigate '{step}' timed out after {seconds}s")]
    Timeout { step: String, seconds: u64 },
}

/// Abstraction over "run an investigation" so tests don't actually shell
/// out to the `powderfinger` binary.
#[async_trait]
pub trait Dispatcher: Send + Sync {
    async fn dispatch(
        &self,
        tenant: &str,
        subscription: &str,
        trigger: &TriggerPattern,
        event: &ActivityLogEvent,
    ) -> Result<(), DispatchError>;
}

/// Production dispatcher: spawns `powderfinger investigate run`.
pub struct ProcessDispatcher {
    pub binary: PathBuf,
    pub output_dir: PathBuf,
}

impl ProcessDispatcher {
    pub fn new<P: Into<PathBuf>>(binary: P, output_dir: P) -> Self {
        Self {
            binary: binary.into(),
            output_dir: output_dir.into(),
        }
    }
}

impl Default for ProcessDispatcher {
    fn default() -> Self {
        Self {
            binary: PathBuf::from("powderfinger"),
            output_dir: PathBuf::from("./investigate"),
        }
    }
}

#[async_trait]
impl Dispatcher for ProcessDispatcher {
    async fn dispatch(
        &self,
        tenant: &str,
        subscription: &str,
        trigger: &TriggerPattern,
        event: &ActivityLogEvent,
    ) -> Result<(), DispatchError> {
        info!(
            trigger = %trigger.name,
            operation = %event.operation_name,
            "dispatching investigate run"
        );

        let mut cmd = Command::new(&self.binary);
        cmd.arg("investigate")
            .arg("run")
            .arg(tenant)
            .arg("--pattern")
            .arg(&trigger.investigation_pattern)
            .arg("--subscription")
            .arg(subscription)
            .arg("--output-dir")
            .arg(&self.output_dir)
            .stdout(Stdio::inherit())
            .stderr(Stdio::piped());

        let output = tokio::time::timeout(std::time::Duration::from_secs(300), cmd.output())
            .await
            .map_err(|_| DispatchError::Timeout {
                step: trigger.name.clone(),
                seconds: 300,
            })?
            .map_err(DispatchError::Spawn)?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
            warn!(status = ?output.status, stderr = %stderr, "investigate run failed");
            return Err(DispatchError::NonZero {
                status: output.status.code().unwrap_or(-1),
                stderr,
            });
        }
        Ok(())
    }
}

/// What the recording dispatcher remembers about one dispatch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedDispatch {
    pub tenant: String,
    pub subscription: String,
    pub trigger_name: String,
    pub investigation_pattern: String,
    pub operation_name: String,
}

/// Test dispatcher that records calls without spawning processes.
#[derive(Default)]
pub struct RecordingDispatcher {
    calls: Mutex<Vec<RecordedDispatch>>,
}

impl RecordingDispatcher {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn calls(&self) -> Vec<RecordedDispatch> {
        self.calls.lock().expect("poisoned").clone()
    }
}

#[async_trait]
impl Dispatcher for RecordingDispatcher {
    async fn dispatch(
        &self,
        tenant: &str,
        subscription: &str,
        trigger: &TriggerPattern,
        event: &ActivityLogEvent,
    ) -> Result<(), DispatchError> {
        self.calls.lock().expect("poisoned").push(RecordedDispatch {
            tenant: tenant.to_string(),
            subscription: subscription.to_string(),
            trigger_name: trigger.name.clone(),
            investigation_pattern: trigger.investigation_pattern.clone(),
            operation_name: event.operation_name.clone(),
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn recording_dispatcher_captures_calls() {
        let d = RecordingDispatcher::new();
        let trig = TriggerPattern {
            name: "kv".into(),
            activity_log_query: "q".into(),
            investigation_pattern: "kv-exfil-debate".into(),
        };
        let ev = ActivityLogEvent {
            operation_name: "op".into(),
            event_timestamp: None,
            resource_id: None,
            caller: None,
            correlation_id: None,
        };
        d.dispatch("t", "s", &trig, &ev).await.unwrap();
        let calls = d.calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].trigger_name, "kv");
        assert_eq!(calls[0].investigation_pattern, "kv-exfil-debate");
    }
}
