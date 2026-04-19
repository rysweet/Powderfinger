use super::*;
use crate::killchain::{Killchain, KillchainStep, StepConnection};
use crate::weakness::Weakness;

fn make_step(
    id: &str,
    cwe: &str,
    order: u32,
    phase: KillchainPhase,
    severity: Severity,
) -> KillchainStep {
    KillchainStep {
        id: id.into(),
        weakness: Weakness::new(format!("Weakness {id}"), "test")
            .with_cwe(cwe)
            .with_severity(severity),
        phase,
        prerequisites: vec![],
        outputs: vec![],
        order,
        expected_resources: vec![],
    }
}

fn sample_killchain() -> Killchain {
    let mut kc = Killchain::new("Test Attack Path", "demo");
    kc.add_step(make_step(
        "s1",
        "CWE-532",
        1,
        KillchainPhase::InitialAccess,
        Severity::High,
    ));
    kc.add_step(make_step(
        "s2",
        "CWE-522",
        2,
        KillchainPhase::CredentialAccess,
        Severity::Critical,
    ));
    kc.add_step(make_step(
        "s3",
        "CWE-269",
        3,
        KillchainPhase::PrivilegeEscalation,
        Severity::High,
    ));
    kc.add_step(make_step(
        "s4",
        "CWE-94",
        4,
        KillchainPhase::Exfiltration,
        Severity::Critical,
    ));
    kc.add_connection(StepConnection {
        from_step: "s1".into(),
        to_step: "s2".into(),
        data_flow: "leaked_secret".into(),
        description: "Log exposure feeds cred access".into(),
        alternatives: vec![],
    });
    kc.add_connection(StepConnection {
        from_step: "s2".into(),
        to_step: "s3".into(),
        data_flow: "stolen_cred".into(),
        description: "Cred feeds privesc".into(),
        alternatives: vec![],
    });
    kc.add_connection(StepConnection {
        from_step: "s3".into(),
        to_step: "s4".into(),
        data_flow: "elevated_access".into(),
        description: "Privesc feeds exfil".into(),
        alternatives: vec![],
    });
    kc
}

#[test]
fn test_from_killchain_produces_nodes_and_edges() {
    let kc = sample_killchain();
    let graph = AttackGraph::from_killchain(&kc);
    assert_eq!(graph.nodes.len(), 4);
    assert_eq!(graph.edges.len(), 3);
    assert_eq!(graph.name, "Test Attack Path");
}

#[test]
fn test_entry_point_detection() {
    let kc = sample_killchain();
    let graph = AttackGraph::from_killchain(&kc);
    let s1 = graph.find_node("s1").unwrap();
    assert_eq!(s1.node_type, AttackNodeType::EntryPoint);
    assert!(s1.internet_exposed);
}

#[test]
fn test_high_value_target_detection() {
    let kc = sample_killchain();
    let graph = AttackGraph::from_killchain(&kc);
    let s4 = graph.find_node("s4").unwrap();
    assert_eq!(s4.node_type, AttackNodeType::HighValueTarget);
    assert!(s4.high_value);
}

#[test]
fn test_exploitability_scores_positive() {
    let kc = sample_killchain();
    let graph = AttackGraph::from_killchain(&kc);
    for node in &graph.nodes {
        assert!(
            node.exploitability_score > 0.0,
            "score should be positive for {}",
            node.id
        );
        assert!(
            node.exploitability_score <= 10.0,
            "score should be <= 10 for {}",
            node.id
        );
    }
}

#[test]
fn test_entry_point_has_highest_reachability() {
    let kc = sample_killchain();
    let graph = AttackGraph::from_killchain(&kc);
    let s1 = graph.find_node("s1").unwrap();
    let s3 = graph.find_node("s3").unwrap();
    assert!(s1.exploitability_score > s3.exploitability_score);
}

#[test]
fn test_critical_path_sorted_descending() {
    let kc = sample_killchain();
    let graph = AttackGraph::from_killchain(&kc);
    let path = graph.critical_path();
    for w in path.windows(2) {
        assert!(w[0].exploitability_score >= w[1].exploitability_score);
    }
}

#[test]
fn test_adjacency_map() {
    let kc = sample_killchain();
    let graph = AttackGraph::from_killchain(&kc);
    let adj = graph.adjacency();
    assert_eq!(adj.get("s1").unwrap(), &vec!["s2".to_string()]);
    assert_eq!(adj.get("s2").unwrap(), &vec!["s3".to_string()]);
    assert!(!adj.contains_key("s4"));
}

#[test]
fn test_total_risk_score() {
    let kc = sample_killchain();
    let graph = AttackGraph::from_killchain(&kc);
    assert!(graph.total_risk_score > 0.0);
    assert!(graph.total_risk_score <= 10.0);
}

#[test]
fn test_to_mermaid_output() {
    let kc = sample_killchain();
    let graph = AttackGraph::from_killchain(&kc);
    let mermaid = graph.to_mermaid();
    assert!(mermaid.starts_with("graph LR"));
    assert!(mermaid.contains("s1"));
    assert!(mermaid.contains("s2"));
    assert!(mermaid.contains("-->"));
}

#[test]
fn test_to_dot_output() {
    let kc = sample_killchain();
    let graph = AttackGraph::from_killchain(&kc);
    let dot = graph.to_dot();
    assert!(dot.starts_with("digraph"));
    assert!(dot.contains("rankdir=LR"));
    assert!(dot.contains("->"));
    assert!(dot.contains("score="));
}

#[test]
fn test_empty_killchain() {
    let kc = Killchain::new("Empty", "no steps");
    let graph = AttackGraph::from_killchain(&kc);
    assert!(graph.nodes.is_empty());
    assert!(graph.edges.is_empty());
    assert_eq!(graph.total_risk_score, 0.0);
}

#[test]
fn test_single_step_killchain() {
    let mut kc = Killchain::new("Single", "one step");
    kc.add_step(make_step(
        "s1",
        "CWE-79",
        1,
        KillchainPhase::Execution,
        Severity::Medium,
    ));
    let graph = AttackGraph::from_killchain(&kc);
    assert_eq!(graph.nodes.len(), 1);
    assert!(graph.edges.is_empty());
    assert!(graph.total_risk_score > 0.0);
}

#[test]
fn test_serialization_roundtrip() {
    let kc = sample_killchain();
    let graph = AttackGraph::from_killchain(&kc);
    let json = serde_json::to_string(&graph).unwrap();
    let parsed: AttackGraph = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed.nodes.len(), graph.nodes.len());
    assert_eq!(parsed.edges.len(), graph.edges.len());
    assert_eq!(parsed.name, graph.name);
}

#[test]
fn test_severity_to_weight() {
    assert_eq!(severity_to_weight(&Severity::Critical), 10.0);
    assert_eq!(severity_to_weight(&Severity::High), 8.0);
    assert_eq!(severity_to_weight(&Severity::Medium), 5.0);
    assert_eq!(severity_to_weight(&Severity::Low), 2.0);
}

#[test]
fn test_reachability_factor() {
    assert_eq!(reachability_factor(0, 4), 1.0);
    assert!(reachability_factor(1, 4) < 1.0);
    assert!(reachability_factor(3, 4) < reachability_factor(0, 4));
    assert_eq!(reachability_factor(0, 1), 1.0);
}

#[test]
fn test_compute_exploitability_capped() {
    assert_eq!(compute_exploitability(15.0, 1.0), 10.0);
    assert_eq!(compute_exploitability(5.0, 0.5), 2.5);
}

#[test]
fn test_dot_escape() {
    assert_eq!(dot_escape("hello\"world"), "hello\\\"world");
    assert_eq!(dot_escape("line\nnew"), "line\\nnew");
}

#[test]
fn test_mermaid_escape() {
    assert_eq!(mermaid_escape("a<b>c"), "a&lt;b&gt;c");
    assert_eq!(mermaid_escape("say \"hi\""), "say &quot;hi&quot;");
}

#[test]
fn test_find_node_missing() {
    let kc = sample_killchain();
    let graph = AttackGraph::from_killchain(&kc);
    assert!(graph.find_node("nonexistent").is_none());
}
