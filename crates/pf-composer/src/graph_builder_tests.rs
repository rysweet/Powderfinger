//! TDD tests for graph builder (#220).
//! Covers Gherkin scenarios from design consolidation §8.3.

use super::*;
use pf_types::attack_graph::{
    AttackComplexity, AttackEdge, AttackGraph, AttackNode, AttackNodeType, ExploitabilityScore,
};
use pf_types::killchain::{Killchain, KillchainPhase, KillchainStep};
use pf_types::weakness::Weakness;

fn make_step(id: &str, cwe: &str, order: u32, phase: KillchainPhase) -> KillchainStep {
    KillchainStep {
        id: id.into(),
        weakness: Weakness::new(format!("Weakness {id}"), "test").with_cwe(cwe),
        phase,
        prerequisites: vec![],
        outputs: vec![],
        order,
        expected_resources: vec![],
    }
}

fn make_3step_killchain() -> Killchain {
    let mut kc = Killchain::new("test-chain", "3-step test");
    kc.add_step(make_step(
        "recon",
        "CWE-200",
        1,
        KillchainPhase::Reconnaissance,
    ));
    kc.add_step(make_step(
        "access",
        "CWE-287",
        2,
        KillchainPhase::InitialAccess,
    ));
    kc.add_step(make_step(
        "privesc",
        "CWE-269",
        3,
        KillchainPhase::PrivilegeEscalation,
    ));
    kc.add_connection(pf_types::killchain::StepConnection {
        from_step: "recon".into(),
        to_step: "access".into(),
        data_flow: "discovered_endpoint".into(),
        description: "Recon reveals endpoint".into(),
        alternatives: vec![],
    });
    kc.add_connection(pf_types::killchain::StepConnection {
        from_step: "access".into(),
        to_step: "privesc".into(),
        data_flow: "initial_foothold".into(),
        description: "Access enables privilege escalation".into(),
        alternatives: vec![],
    });
    kc
}

// ─── Gherkin: Graph from 3-step killchain ───────────────────────────

#[test]
#[should_panic(expected = "not yet implemented")]
fn build_graph_from_3step_killchain() {
    // Given a killchain with steps [Recon, InitialAccess, PrivEsc]
    let kc = make_3step_killchain();

    // When build_attack_graph is called
    let graph = build_attack_graph(&kc).unwrap();

    // Then result is Ok with 3 nodes, 2 edges
    assert_eq!(graph.node_count(), 3);
    assert_eq!(graph.edge_count(), 2);
}

#[test]
#[should_panic(expected = "not yet implemented")]
fn graph_scores_in_valid_range() {
    let kc = make_3step_killchain();
    let graph = build_attack_graph(&kc).unwrap();

    for edge in &graph.edges {
        let score = edge.exploitability.value();
        assert!(score >= 0.0 && score <= 10.0, "score {score} out of range");
    }
}

#[test]
#[should_panic(expected = "not yet implemented")]
fn graph_preserves_killchain_name() {
    let kc = make_3step_killchain();
    let graph = build_attack_graph(&kc).unwrap();
    assert_eq!(graph.name, "test-chain");
}

// ─── Gherkin: Graph rejects oversized input ─────────────────────────

#[test]
fn validate_graph_limits_passes_for_small_graph() {
    let graph = AttackGraph {
        name: "small".into(),
        nodes: vec![AttackNode {
            id: "n1".into(),
            label: "Node 1".into(),
            node_type: AttackNodeType::EntryPoint,
            cwe_id: None,
            techniques: vec![],
            metadata: std::collections::HashMap::new(),
        }],
        edges: vec![],
        paths: vec![],
    };
    assert!(validate_graph_limits(&graph).is_ok());
}

#[test]
fn validate_graph_limits_rejects_too_many_nodes() {
    let nodes: Vec<AttackNode> = (0..1001)
        .map(|i| AttackNode {
            id: format!("n{i}"),
            label: format!("Node {i}"),
            node_type: AttackNodeType::Weakness,
            cwe_id: None,
            techniques: vec![],
            metadata: std::collections::HashMap::new(),
        })
        .collect();
    let graph = AttackGraph {
        name: "oversized".into(),
        nodes,
        edges: vec![],
        paths: vec![],
    };
    let result = validate_graph_limits(&graph);
    assert!(result.is_err());
    match result.unwrap_err() {
        GraphError::TooManyNodes(actual, max) => {
            assert_eq!(actual, 1001);
            assert_eq!(max, MAX_GRAPH_NODES);
        }
        other => panic!("expected TooManyNodes, got {other:?}"),
    }
}

#[test]
fn validate_graph_limits_rejects_too_many_edges() {
    let edges: Vec<AttackEdge> = (0..5001)
        .map(|i| AttackEdge {
            from: format!("n{}", i % 100),
            to: format!("n{}", (i + 1) % 100),
            label: format!("edge {i}"),
            complexity: AttackComplexity::Low,
            exploitability: ExploitabilityScore::new(5.0),
        })
        .collect();
    let graph = AttackGraph {
        name: "too-many-edges".into(),
        nodes: vec![],
        edges,
        paths: vec![],
    };
    let result = validate_graph_limits(&graph);
    assert!(result.is_err());
    match result.unwrap_err() {
        GraphError::TooManyEdges(actual, max) => {
            assert_eq!(actual, 5001);
            assert_eq!(max, MAX_GRAPH_EDGES);
        }
        other => panic!("expected TooManyEdges, got {other:?}"),
    }
}

// ─── Composite graph ────────────────────────────────────────────────

#[test]
#[should_panic(expected = "not yet implemented")]
fn composite_graph_from_multiple_killchains() {
    let kc1 = make_3step_killchain();
    let mut kc2 = Killchain::new("chain-2", "second chain");
    kc2.add_step(make_step("s1", "CWE-79", 1, KillchainPhase::Execution));

    let graph = build_composite_graph(&[kc1, kc2], "composite").unwrap();
    assert!(
        graph.node_count() >= 4,
        "should combine nodes from both chains"
    );
}

// ─── Empty input ────────────────────────────────────────────────────

#[test]
#[should_panic(expected = "not yet implemented")]
fn empty_killchain_produces_empty_graph() {
    let kc = Killchain::new("empty", "no steps");
    let graph = build_attack_graph(&kc).unwrap();
    assert_eq!(graph.node_count(), 0);
    assert_eq!(graph.edge_count(), 0);
}
