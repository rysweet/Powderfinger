//! Agent message bus — broadcast findings between agents during a workflow.
//!
//! Provides a lightweight channel-based pub/sub system for inter-agent
//! communication. Agents can publish findings as they discover them, and
//! other agents can subscribe to see what peers have found so far.
//!
//! Used by the orchestrator to enable progressive context enrichment:
//! later agents in a pipeline see earlier agents' findings.

use pf_agent::context::Finding;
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
    pub fn publish_complete(&self, sender: &str, phase: &str, count: usize, dur_ms: u64) {
        self.publish(AgentMessage {
            sender: sender.into(),
            phase: phase.into(),
            kind: MessageKind::AgentComplete {
                findings_count: count,
                duration_ms: dur_ms,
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
mod tests {
    use super::*;
    use pf_types::weakness::Severity;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn test_finding(cwe: &str) -> Finding {
        Finding {
            id: cwe.into(),
            cwe_id: cwe.into(),
            title: format!("{cwe} test"),
            description: "test".into(),
            severity: Severity::High,
            resource_id: "r1".into(),
            resource_type: "vm".into(),
            evidence: "test".into(),
            remediation: None,
            confidence: 0.8,
            agent_name: "test".into(),
            attack_techniques: vec![],
        }
    }

    #[test]
    fn test_publish_and_retrieve() {
        let bus = MessageBus::new();
        bus.publish_finding("agent-a", "swarm", test_finding("CWE-89"));
        bus.publish_finding("agent-b", "swarm", test_finding("CWE-79"));
        assert_eq!(bus.message_count(), 2);
        assert_eq!(bus.findings().len(), 2);
    }

    #[test]
    fn test_findings_from_agent() {
        let bus = MessageBus::new();
        bus.publish_finding("agent-a", "scan", test_finding("CWE-89"));
        bus.publish_finding("agent-b", "scan", test_finding("CWE-79"));
        let from_a = bus.findings_from("agent-a");
        assert_eq!(from_a.len(), 1);
        assert_eq!(from_a[0].cwe_id, "CWE-89");
    }

    #[test]
    fn test_subscriber_notification() {
        let bus = MessageBus::new();
        let count = Arc::new(AtomicUsize::new(0));
        let count_clone = count.clone();
        bus.subscribe(Arc::new(move |_msg| {
            count_clone.fetch_add(1, Ordering::SeqCst);
        }));
        bus.publish_finding("a", "scan", test_finding("CWE-89"));
        bus.publish_complete("a", "scan", 1, 100);
        assert_eq!(count.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn test_phase_messages() {
        let bus = MessageBus::new();
        bus.publish_phase("static-scan", 0);
        bus.publish_phase("agentic-swarm", 5);
        let msgs = bus.messages();
        assert_eq!(msgs.len(), 2);
        assert!(matches!(msgs[0].kind, MessageKind::PhaseStarted { .. }));
    }

    #[test]
    fn test_empty_bus() {
        let bus = MessageBus::new();
        assert_eq!(bus.message_count(), 0);
        assert!(bus.findings().is_empty());
        assert!(bus.findings_from("nobody").is_empty());
    }

    #[test]
    fn test_bus_clone_shares_state() {
        let bus = MessageBus::new();
        let bus2 = bus.clone();
        bus.publish_finding("a", "scan", test_finding("CWE-89"));
        assert_eq!(bus2.findings().len(), 1);
    }

    #[test]
    fn test_message_serde() {
        let msg = AgentMessage {
            sender: "test".into(),
            phase: "scan".into(),
            kind: MessageKind::FindingDiscovered(test_finding("CWE-89")),
            timestamp_ms: 1000,
        };
        let json = serde_json::to_string(&msg).unwrap();
        let deser: AgentMessage = serde_json::from_str(&json).unwrap();
        assert_eq!(deser.sender, "test");
    }

    #[test]
    fn test_concurrent_publish() {
        let bus = MessageBus::new();
        let handles: Vec<_> = (0..10)
            .map(|i| {
                let b = bus.clone();
                std::thread::spawn(move || {
                    b.publish_finding(&format!("agent-{i}"), "scan", test_finding("CWE-89"));
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(bus.message_count(), 10);
        assert_eq!(bus.findings().len(), 10);
    }

    #[test]
    fn test_subscriber_sees_stored_finding() {
        // Verifies store-before-notify: subscriber can call findings() in callback
        let bus = MessageBus::new();
        let bus_clone = bus.clone();
        let seen = Arc::new(AtomicUsize::new(0));
        let seen_clone = seen.clone();
        bus.subscribe(Arc::new(move |_msg| {
            seen_clone.store(bus_clone.findings().len(), Ordering::SeqCst);
        }));
        bus.publish_finding("a", "scan", test_finding("CWE-89"));
        // Subscriber should have seen 1 finding (store-before-notify)
        assert_eq!(seen.load(Ordering::SeqCst), 1);
    }
}
