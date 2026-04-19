//! Graph utilities for choke-point detection.
//!
//! Provides helper functions used by [`super::choke_points`] to walk
//! the attack graph and compute path-coverage metrics.

use serde::{Deserialize, Serialize};

/// Edge in the choke-point sub-graph linking two resources.
#[allow(dead_code)]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct ChokeEdge {
    pub(crate) from: String,
    pub(crate) to: String,
    pub(crate) weight: f64,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_edge(from: &str, to: &str, weight: f64) -> ChokeEdge {
        ChokeEdge {
            from: from.into(),
            to: to.into(),
            weight,
        }
    }

    // ── Construction ────────────────────────────────────────────────

    #[test]
    fn choke_edge_stores_all_fields() {
        let edge = make_edge("/sub/rg/sa1", "/sub/rg/kv1", 0.85);
        assert_eq!(edge.from, "/sub/rg/sa1");
        assert_eq!(edge.to, "/sub/rg/kv1");
        assert!((edge.weight - 0.85).abs() < f64::EPSILON);
    }

    #[test]
    fn choke_edge_zero_weight() {
        let edge = make_edge("a", "b", 0.0);
        assert!((edge.weight - 0.0).abs() < f64::EPSILON);
    }

    // ── Serde roundtrip ─────────────────────────────────────────────

    #[test]
    fn choke_edge_serde_roundtrip() {
        let edge = make_edge("/sub/rg/sa1", "/sub/rg/kv1", 0.75);
        let json = serde_json::to_string(&edge).expect("serialize");
        let back: ChokeEdge = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back.from, edge.from);
        assert_eq!(back.to, edge.to);
        assert!((back.weight - edge.weight).abs() < f64::EPSILON);
    }

    #[test]
    fn choke_edge_deserialize_from_json_literal() {
        let json = r#"{"from": "res-a", "to": "res-b", "weight": 1.5}"#;
        let edge: ChokeEdge = serde_json::from_str(json).expect("deserialize");
        assert_eq!(edge.from, "res-a");
        assert_eq!(edge.to, "res-b");
        assert!((edge.weight - 1.5).abs() < f64::EPSILON);
    }

    // ── Clone ───────────────────────────────────────────────────────

    #[test]
    fn choke_edge_clone_is_independent() {
        let edge = make_edge("a", "b", 0.5);
        let mut cloned = edge.clone();
        cloned.weight = 9.9;
        assert!((edge.weight - 0.5).abs() < f64::EPSILON);
        assert!((cloned.weight - 9.9).abs() < f64::EPSILON);
    }

    // ── Debug ───────────────────────────────────────────────────────

    #[test]
    fn choke_edge_debug_contains_endpoints() {
        let edge = make_edge("source-node", "target-node", 1.0);
        let debug = format!("{:?}", edge);
        assert!(debug.contains("source-node"));
        assert!(debug.contains("target-node"));
    }
}
