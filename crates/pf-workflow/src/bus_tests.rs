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
        compliance: vec![],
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
    bus.publish_complete("a", "scan", 1, 100, AgentStatus::Success, None);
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
fn test_agent_complete_roundtrips_status_and_error() {
    let bus = MessageBus::new();
    bus.publish_complete(
        "broken-agent",
        "swarm",
        0,
        500,
        AgentStatus::Failed,
        Some("connection refused".into()),
    );
    bus.publish_complete("ok-agent", "swarm", 3, 200, AgentStatus::Success, None);
    let msgs = bus.messages();
    assert_eq!(msgs.len(), 2);

    // First message: failed agent
    match &msgs[0].kind {
        MessageKind::AgentComplete {
            findings_count,
            status,
            error,
            ..
        } => {
            assert_eq!(*findings_count, 0);
            assert_eq!(*status, AgentStatus::Failed);
            assert_eq!(error.as_deref(), Some("connection refused"));
        }
        other => panic!("Expected AgentComplete, got {other:?}"),
    }

    // Second message: success agent
    match &msgs[1].kind {
        MessageKind::AgentComplete {
            findings_count,
            status,
            error,
            ..
        } => {
            assert_eq!(*findings_count, 3);
            assert_eq!(*status, AgentStatus::Success);
            assert!(error.is_none());
        }
        other => panic!("Expected AgentComplete, got {other:?}"),
    }
}

#[test]
fn test_agent_complete_serde_with_status_and_error() {
    let msg = AgentMessage {
        sender: "test".into(),
        phase: "swarm".into(),
        kind: MessageKind::AgentComplete {
            findings_count: 0,
            duration_ms: 100,
            status: AgentStatus::Failed,
            error: Some("timeout".into()),
        },
        timestamp_ms: 2000,
    };
    let json = serde_json::to_string(&msg).unwrap();
    let deser: AgentMessage = serde_json::from_str(&json).unwrap();
    match deser.kind {
        MessageKind::AgentComplete { status, error, .. } => {
            assert_eq!(status, AgentStatus::Failed);
            assert_eq!(error.as_deref(), Some("timeout"));
        }
        other => panic!("Expected AgentComplete, got {other:?}"),
    }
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
