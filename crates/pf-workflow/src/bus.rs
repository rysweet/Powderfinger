//! Agent message bus — broadcast findings between agents during a workflow.
//!
//! Provides a lightweight channel-based pub/sub system for inter-agent
//! communication. Agents can publish findings as they discover them, and
//! other agents can subscribe to see what peers have found so far.
//!
//! Used by the orchestrator to enable progressive context enrichment:
//! later agents in a pipeline see earlier agents' findings.

use pf_agent::context::Finding;
use pf_agent::result::AgentStatus;
use serde::{Deserialize, Serialize};
use std::sync::{Arc, Mutex};

/// A message published on the agent bus.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentMessage {
    pub sender: String,
    pub phase: String,
    pub kind: MessageKind,
    pub timestamp_ms: u64,
}

/// The kind of message an agent can publish.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[allow(clippy::large_enum_variant)]
pub enum MessageKind {
    /// A new finding was discovered.
    FindingDiscovered(Finding),
    /// Agent completed its work.
    AgentComplete {
        findings_count: usize,
        duration_ms: u64,
        status: AgentStatus,
        error: Option<String>,
    },
    /// Phase transition marker.
    PhaseStarted { phase: String, agent_count: usize },
    /// Investigation progress update.
    Progress { message: String },
}

/// Callback type for bus subscribers.
pub type Subscriber = Arc<dyn Fn(&AgentMessage) + Send + Sync>;

/// Shared message bus for inter-agent communication.
#[derive(Clone)]
pub struct MessageBus {
    messages: Arc<Mutex<Vec<AgentMessage>>>,
    subscribers: Arc<Mutex<Vec<Subscriber>>>,
}

impl MessageBus {
    pub fn new() -> Self {
        Self {
            messages: Arc::new(Mutex::new(Vec::new())),
            subscribers: Arc::new(Mutex::new(Vec::new())),
        }
    }

    /// Publish a message to the bus. Stores first, then notifies subscribers.
    ///
    /// Subscribers are invoked outside the lock to prevent deadlock if a
    /// callback re-enters the bus.
    pub fn publish(&self, msg: AgentMessage) {
        // Store first so subscribers can see the message via findings()/messages()
        match self.messages.lock() {
            Ok(mut msgs) => msgs.push(msg.clone()),
            Err(e) => {
                tracing::error!("MessageBus: messages lock poisoned, message dropped: {e}");
                return;
            }
        }
        // Snapshot subscribers to avoid holding lock during callbacks
        let snapshot: Vec<Subscriber> = match self.subscribers.lock() {
            Ok(subs) => subs.clone(),
            Err(e) => {
                tracing::error!("MessageBus: subscribers lock poisoned: {e}");
                return;
            }
        };
        for sub in &snapshot {
            sub(&msg);
        }
    }

    /// Subscribe to messages on the bus.
    ///
    /// Note: subscribers accumulate for the bus lifetime — there is no
    /// unsubscribe mechanism. This is acceptable for the current
    /// single-investigation-run use case.
    pub fn subscribe(&self, callback: Subscriber) {
        match self.subscribers.lock() {
            Ok(mut subs) => subs.push(callback),
            Err(e) => tracing::error!("MessageBus: subscribers lock poisoned: {e}"),
        }
    }

    /// Get all messages published so far.
    pub fn messages(&self) -> Vec<AgentMessage> {
        self.messages
            .lock()
            .unwrap_or_else(|e| {
                tracing::error!("MessageBus: messages lock poisoned: {e}");
                e.into_inner()
            })
            .clone()
    }

    /// Get only findings from the bus.
    pub fn findings(&self) -> Vec<Finding> {
        self.messages()
            .into_iter()
            .filter_map(|m| match m.kind {
                MessageKind::FindingDiscovered(f) => Some(f),
                _ => None,
            })
            .collect()
    }

    /// Get findings from a specific agent.
    pub fn findings_from(&self, agent: &str) -> Vec<Finding> {
        self.messages()
            .into_iter()
            .filter(|m| m.sender == agent)
            .filter_map(|m| match m.kind {
                MessageKind::FindingDiscovered(f) => Some(f),
                _ => None,
            })
            .collect()
    }

    /// Count total messages.
    pub fn message_count(&self) -> usize {
        self.messages
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }

    /// Publish a finding discovery.
    pub fn publish_finding(&self, sender: &str, phase: &str, finding: Finding) {
        self.publish(AgentMessage {
            sender: sender.into(),
            phase: phase.into(),
            kind: MessageKind::FindingDiscovered(finding),
            timestamp_ms: now_ms(),
        });
    }

    /// Publish agent completion.
    pub fn publish_complete(
        &self,
        sender: &str,
        phase: &str,
        count: usize,
        dur_ms: u64,
        status: AgentStatus,
        error: Option<String>,
    ) {
        self.publish(AgentMessage {
            sender: sender.into(),
            phase: phase.into(),
            kind: MessageKind::AgentComplete {
                findings_count: count,
                duration_ms: dur_ms,
                status,
                error,
            },
            timestamp_ms: now_ms(),
        });
    }

    /// Publish a phase start.
    pub fn publish_phase(&self, phase: &str, agent_count: usize) {
        self.publish(AgentMessage {
            sender: "orchestrator".into(),
            phase: phase.into(),
            kind: MessageKind::PhaseStarted {
                phase: phase.into(),
                agent_count,
            },
            timestamp_ms: now_ms(),
        });
    }
}

impl Default for MessageBus {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for MessageBus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MessageBus")
            .field("message_count", &self.message_count())
            .finish()
    }
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[cfg(test)]
#[path = "bus_tests.rs"]
mod tests;
