//! TDD tests for attack graph types (#220).
//! Covers graph construction, path computation, rendering, and security controls.

use super::*;

// ─── Helpers ────────────────────────────────────────────────────────

fn make_node(id: &str, node_type: AttackNodeType) -> AttackNode {
    AttackNode {
        id: id.into(),
        label: format!("Node {id}"),
        node_type,
        cwe_id: None,
        techniques: vec![],
        metadata: HashMap::new(),
    }
}

fn make_edge(from: &str, to: &str, score: f64) -> AttackEdge {
    AttackEdge {
        from: from.into(),
        to: to.into(),
        label: format!("{from} -> {to}"),
        complexity: AttackComplexity::Medium,
        exploitability: ExploitabilityScore::new(score),
    }
}

fn make_3step_graph() -> AttackGraph {
    AttackGraph {
        name: "test-graph".into(),
        nodes: vec![
            make_node("recon", AttackNodeType::EntryPoint),
            make_node("access", AttackNodeType::Weakness),
            make_node("privesc", AttackNodeType::Objective),
        ],
        edges: vec![
            make_edge("recon", "access", 7.0),
            make_edge("access", "privesc", 5.0),
        ],
        paths: vec![],
    }
}

// ─── ExploitabilityScore (SEC-GRAPH-4) ──────────────────────────────

#[test]
fn score_normal_value() {
    let s = ExploitabilityScore::new(7.5);
    assert!((s.value() - 7.5).abs() < f64::EPSILON);
}

#[test]
fn score_clamps_to_zero() {
    let s = ExploitabilityScore::new(-1.0);
    assert!((s.value() - 0.0).abs() < f64::EPSILON);
}

#[test]
fn score_clamps_to_ten() {
    let s = ExploitabilityScore::new(15.0);
    assert!((s.value() - 10.0).abs() < f64::EPSILON);
}

#[test]
fn score_nan_becomes_zero() {
    let s = ExploitabilityScore::new(f64::NAN);
    assert!((s.value() - 0.0).abs() < f64::EPSILON);
}

#[test]
fn score_positive_inf_becomes_zero() {
    let s = ExploitabilityScore::new(f64::INFINITY);
    assert!((s.value() - 0.0).abs() < f64::EPSILON);
}

#[test]
fn score_negative_inf_becomes_zero() {
    let s = ExploitabilityScore::new(f64::NEG_INFINITY);
    assert!((s.value() - 0.0).abs() < f64::EPSILON);
}

#[test]
fn score_zero_is_valid() {
    let s = ExploitabilityScore::new(0.0);
    assert!((s.value() - 0.0).abs() < f64::EPSILON);
}

#[test]
fn score_ten_is_valid() {
    let s = ExploitabilityScore::new(10.0);
    assert!((s.value() - 10.0).abs() < f64::EPSILON);
}

#[test]
fn score_serialization_roundtrip() {
    let s = ExploitabilityScore::new(8.5);
    let json = serde_json::to_string(&s).unwrap();
    let parsed: ExploitabilityScore = serde_json::from_str(&json).unwrap();
    assert!((parsed.value() - 8.5).abs() < f64::EPSILON);
}

// ─── AttackNodeType ─────────────────────────────────────────────────

#[test]
fn node_type_serialization() {
    let types = vec![
        (AttackNodeType::EntryPoint, "\"entry_point\""),
        (AttackNodeType::Weakness, "\"weakness\""),
        (AttackNodeType::Pivot, "\"pivot\""),
        (AttackNodeType::Objective, "\"objective\""),
    ];
    for (t, expected) in types {
        let json = serde_json::to_string(&t).unwrap();
        assert_eq!(json, expected, "NodeType {t:?} serialization mismatch");
    }
}

// ─── AttackComplexity ───────────────────────────────────────────────

#[test]
fn complexity_serialization() {
    let c = AttackComplexity::High;
    let json = serde_json::to_string(&c).unwrap();
    assert_eq!(json, "\"high\"");
    let parsed: AttackComplexity = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed, c);
}

// ─── AttackNode ─────────────────────────────────────────────────────

#[test]
fn node_roundtrip() {
    let mut node = make_node("test", AttackNodeType::Weakness);
    node.cwe_id = Some("CWE-798".into());
    node.metadata
        .insert("phase".into(), "credential-access".into());
    let json = serde_json::to_string(&node).unwrap();
    let parsed: AttackNode = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed.id, node.id);
    assert_eq!(parsed.cwe_id, Some("CWE-798".into()));
    assert_eq!(
        parsed.metadata.get("phase"),
        Some(&"credential-access".into())
    );
}

#[test]
fn node_empty_optional_fields_skipped() {
    let node = make_node("test", AttackNodeType::EntryPoint);
    let json = serde_json::to_string(&node).unwrap();
    assert!(
        !json.contains("cwe_id"),
        "cwe_id should be skipped when None"
    );
    assert!(
        !json.contains("techniques"),
        "techniques should be skipped when empty"
    );
    assert!(
        !json.contains("metadata"),
        "metadata should be skipped when empty"
    );
}

// ─── AttackEdge ─────────────────────────────────────────────────────

#[test]
fn edge_roundtrip() {
    let edge = make_edge("a", "b", 6.5);
    let json = serde_json::to_string(&edge).unwrap();
    let parsed: AttackEdge = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed.from, "a");
    assert_eq!(parsed.to, "b");
    assert!((parsed.exploitability.value() - 6.5).abs() < f64::EPSILON);
}

// ─── AttackGraph structure ──────────────────────────────────────────

#[test]
fn graph_3step_structure() {
    let g = make_3step_graph();
    assert_eq!(g.node_count(), 3);
    assert_eq!(g.edge_count(), 2);
}

#[test]
fn graph_serialization_roundtrip() {
    let g = make_3step_graph();
    let json = serde_json::to_string(&g).unwrap();
    let parsed: AttackGraph = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed.name, "test-graph");
    assert_eq!(parsed.node_count(), 3);
    assert_eq!(parsed.edge_count(), 2);
}

#[test]
fn graph_empty_paths_skipped_in_json() {
    let g = make_3step_graph();
    let json = serde_json::to_string(&g).unwrap();
    assert!(!json.contains("paths"), "empty paths should be skipped");
}

// ─── Critical path computation (SEC-GRAPH-1) ────────────────────────

#[test]
#[should_panic(expected = "not yet implemented")]
fn compute_critical_paths_returns_paths() {
    let g = make_3step_graph();
    // Should find one path: recon -> access -> privesc
    let paths = g.compute_critical_paths(DEFAULT_MAX_PATHS).unwrap();
    assert!(!paths.is_empty());
    assert_eq!(paths[0].nodes, vec!["recon", "access", "privesc"]);
}

#[test]
#[should_panic(expected = "not yet implemented")]
fn compute_critical_paths_respects_max_paths() {
    let g = make_3step_graph();
    let paths = g.compute_critical_paths(1).unwrap();
    assert!(paths.len() <= 1);
}

#[test]
#[should_panic(expected = "not yet implemented")]
fn compute_critical_paths_scores_in_valid_range() {
    let g = make_3step_graph();
    let paths = g.compute_critical_paths(DEFAULT_MAX_PATHS).unwrap();
    for path in &paths {
        assert!(path.total_score >= 0.0);
        assert!(path.total_score.is_finite());
    }
}

// ─── Rendering (SEC-GRAPH-2) ────────────────────────────────────────

#[test]
#[should_panic(expected = "not yet implemented")]
fn to_mermaid_produces_output() {
    let g = make_3step_graph();
    let mermaid = g.to_mermaid();
    assert!(
        mermaid.contains("graph"),
        "mermaid should contain graph directive"
    );
}

#[test]
#[should_panic(expected = "not yet implemented")]
fn to_mermaid_escapes_special_chars() {
    let mut g = make_3step_graph();
    g.nodes[0].label = "Node <script>alert('xss')</script>".into();
    let mermaid = g.to_mermaid();
    assert!(
        !mermaid.contains("<script>"),
        "mermaid must escape HTML in labels"
    );
}

#[test]
#[should_panic(expected = "not yet implemented")]
fn to_dot_produces_output() {
    let g = make_3step_graph();
    let dot = g.to_dot();
    assert!(dot.contains("digraph"), "DOT should contain digraph");
}

#[test]
#[should_panic(expected = "not yet implemented")]
fn to_dot_escapes_quotes_in_labels() {
    let mut g = make_3step_graph();
    g.nodes[0].label = r#"Node "with quotes""#.into();
    let dot = g.to_dot();
    assert!(
        !dot.contains(r#"label="Node "with"#),
        "DOT must escape quotes in labels"
    );
}

// ─── GraphError ─────────────────────────────────────────────────────

#[test]
fn graph_error_too_many_nodes_message() {
    let e = GraphError::TooManyNodes(1500, 1000);
    assert_eq!(
        e.to_string(),
        "graph exceeds maximum node count (1500 > 1000)"
    );
}

#[test]
fn graph_error_too_many_edges_message() {
    let e = GraphError::TooManyEdges(6000, 5000);
    assert_eq!(
        e.to_string(),
        "graph exceeds maximum edge count (6000 > 5000)"
    );
}

#[test]
fn graph_error_cycle_detected_message() {
    let e = GraphError::CycleDetected("node-42".into());
    assert_eq!(e.to_string(), "cycle detected at node node-42");
}

#[test]
fn graph_error_depth_limit_message() {
    let e = GraphError::DepthLimitExceeded(150, 100);
    assert_eq!(e.to_string(), "DFS depth limit exceeded (150 > 100)");
}

// ─── Constants ──────────────────────────────────────────────────────

#[test]
fn security_constants_are_sane() {
    assert_eq!(MAX_GRAPH_NODES, 1_000);
    assert_eq!(MAX_GRAPH_EDGES, 5_000);
    assert_eq!(MAX_DFS_DEPTH, 100);
    assert_eq!(MAX_DFS_VISITED, 10_000);
    assert_eq!(DEFAULT_MAX_PATHS, 10);
}

// ─── AttackPath ─────────────────────────────────────────────────────

#[test]
fn attack_path_roundtrip() {
    let path = AttackPath {
        nodes: vec!["a".into(), "b".into(), "c".into()],
        total_score: 12.5,
        complexity: AttackComplexity::Medium,
    };
    let json = serde_json::to_string(&path).unwrap();
    let parsed: AttackPath = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed.nodes, path.nodes);
    assert!((parsed.total_score - 12.5).abs() < f64::EPSILON);
}
