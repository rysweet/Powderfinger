//! Killchain → AttackGraph builder (#220).
//!
//! Converts killchains into attack graphs with node/edge limits (SEC-GRAPH-3).

use pf_types::attack_graph::{AttackGraph, GraphError, MAX_GRAPH_EDGES, MAX_GRAPH_NODES};
use pf_types::killchain::Killchain;

/// Build an attack graph from a single killchain.
///
/// SEC-GRAPH-3: Returns Err if the resulting graph exceeds node/edge limits.
pub fn build_attack_graph(killchain: &Killchain) -> Result<AttackGraph, GraphError> {
    build_composite_graph(std::slice::from_ref(killchain), &killchain.name)
}

/// Build a composite attack graph from multiple killchains.
///
/// SEC-GRAPH-3: Returns Err if the resulting graph exceeds node/edge limits.
pub fn build_composite_graph(
    killchains: &[Killchain],
    name: impl Into<String>,
) -> Result<AttackGraph, GraphError> {
    let _ = killchains;
    let _ = name.into();
    todo!("implement graph building with node/edge caps")
}

/// Validate that a graph does not exceed security limits.
pub fn validate_graph_limits(graph: &AttackGraph) -> Result<(), GraphError> {
    if graph.node_count() > MAX_GRAPH_NODES {
        return Err(GraphError::TooManyNodes(
            graph.node_count(),
            MAX_GRAPH_NODES,
        ));
    }
    if graph.edge_count() > MAX_GRAPH_EDGES {
        return Err(GraphError::TooManyEdges(
            graph.edge_count(),
            MAX_GRAPH_EDGES,
        ));
    }
    Ok(())
}

#[cfg(test)]
#[path = "graph_builder_tests.rs"]
mod graph_builder_tests;
