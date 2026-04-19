//! Attack path graph types for killchain visualization (#220).
//!
//! Supports graph construction from killchains, critical path computation,
//! and rendering to Mermaid/DOT formats with security controls for DoS
//! prevention (SEC-GRAPH-1..4).

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

use crate::attack::AttackTechnique;

/// Maximum allowed nodes in a graph (SEC-GRAPH-3).
pub const MAX_GRAPH_NODES: usize = 1_000;
/// Maximum allowed edges in a graph (SEC-GRAPH-3).
pub const MAX_GRAPH_EDGES: usize = 5_000;
/// Maximum DFS depth for path computation (SEC-GRAPH-1).
pub const MAX_DFS_DEPTH: usize = 100;
/// Maximum visited nodes during path computation (SEC-GRAPH-1).
pub const MAX_DFS_VISITED: usize = 10_000;
/// Default maximum paths to return.
pub const DEFAULT_MAX_PATHS: usize = 10;

/// Errors during graph construction and path computation.
#[derive(Debug, thiserror::Error, Clone, PartialEq)]
pub enum GraphError {
    #[error("graph exceeds maximum node count ({0} > {1})")]
    TooManyNodes(usize, usize),
    #[error("graph exceeds maximum edge count ({0} > {1})")]
    TooManyEdges(usize, usize),
    #[error("cycle detected at node {0}")]
    CycleDetected(String),
    #[error("DFS depth limit exceeded ({0} > {1})")]
    DepthLimitExceeded(usize, usize),
    #[error("DFS visited limit exceeded ({0} > {1})")]
    VisitedLimitExceeded(usize, usize),
}

/// Type of node in the attack graph.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AttackNodeType {
    /// Entry point (initial access)
    EntryPoint,
    /// Standard weakness exploitation step
    Weakness,
    /// Pivot point between phases
    Pivot,
    /// Final objective
    Objective,
}

/// Complexity classification for attack edges.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AttackComplexity {
    Low,
    Medium,
    High,
}

/// An exploitability score for graph edges.
///
/// SEC-GRAPH-4: All non-finite values (NaN, +inf, -inf) become 0.0.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ExploitabilityScore(f64);

impl ExploitabilityScore {
    /// Create a new score, clamping to [0.0, 10.0].
    /// Non-finite values (NaN, ±infinity) become 0.0.
    pub fn new(value: f64) -> Self {
        if !value.is_finite() {
            return Self(0.0);
        }
        Self(value.clamp(0.0, 10.0))
    }

    pub fn value(&self) -> f64 {
        self.0
    }
}

/// A node in the attack graph.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AttackNode {
    pub id: String,
    pub label: String,
    pub node_type: AttackNodeType,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwe_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub techniques: Vec<AttackTechnique>,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub metadata: HashMap<String, String>,
}

/// A directed edge in the attack graph.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AttackEdge {
    pub from: String,
    pub to: String,
    pub label: String,
    pub complexity: AttackComplexity,
    pub exploitability: ExploitabilityScore,
}

/// A critical path through the attack graph.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AttackPath {
    pub nodes: Vec<String>,
    pub total_score: f64,
    pub complexity: AttackComplexity,
}

/// An attack graph built from one or more killchains.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttackGraph {
    pub name: String,
    pub nodes: Vec<AttackNode>,
    pub edges: Vec<AttackEdge>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<AttackPath>,
}

impl AttackGraph {
    /// Compute critical (highest-scoring) paths through the graph.
    ///
    /// SEC-GRAPH-1: Enforces DFS depth ≤ MAX_DFS_DEPTH and visited ≤ MAX_DFS_VISITED.
    pub fn compute_critical_paths(&self, max_paths: usize) -> Result<Vec<AttackPath>, GraphError> {
        let _ = max_paths;
        todo!("implement critical path computation with DFS limits")
    }

    /// Render as Mermaid diagram text.
    /// SEC-GRAPH-2: Escapes labels to prevent injection.
    pub fn to_mermaid(&self) -> String {
        todo!("implement mermaid rendering with label escaping")
    }

    /// Render as Graphviz DOT format.
    /// SEC-GRAPH-2: Escapes labels to prevent injection.
    pub fn to_dot(&self) -> String {
        todo!("implement DOT rendering with label escaping")
    }

    /// Node count.
    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    /// Edge count.
    pub fn edge_count(&self) -> usize {
        self.edges.len()
    }
}

#[cfg(test)]
#[path = "attack_graph_tests.rs"]
mod attack_graph_tests;
