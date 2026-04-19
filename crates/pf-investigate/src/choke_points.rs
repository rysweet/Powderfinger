//! Choke-point analysis for remediation prioritization.
//!
//! Identifies resources that appear on many attack paths so that fixing
//! a single choke point can neutralize multiple kill-chains at once.
//! Works on top of the attack graph produced by [`super::attack_graph`].

use serde::{Deserialize, Serialize};

// ── Core types ──────────────────────────────────────────────────────

/// A resource identified as a choke point in the attack graph.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChokePoint {
    /// Azure resource ID or logical identifier.
    pub resource_id: String,
    /// Human-readable label.
    pub label: String,
    /// Number of distinct attack paths passing through this resource.
    pub path_count: usize,
    /// CWE IDs associated with findings on this resource.
    pub cwe_ids: Vec<String>,
}

/// Result of a choke-point analysis run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChokePointReport {
    /// Choke points ordered by descending impact (path_count).
    pub choke_points: Vec<ChokePoint>,
    /// Total attack paths analyzed.
    pub total_paths: usize,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_choke_point(resource_id: &str, path_count: usize) -> ChokePoint {
        ChokePoint {
            resource_id: resource_id.into(),
            label: resource_id.rsplit('/').next().unwrap_or(resource_id).into(),
            path_count,
            cwe_ids: vec!["CWE-200".into()],
        }
    }

    // ── ChokePoint construction ─────────────────────────────────────

    #[test]
    fn choke_point_stores_all_fields() {
        let cp = ChokePoint {
            resource_id: "/sub/rg/sa1".into(),
            label: "sa1".into(),
            path_count: 5,
            cwe_ids: vec!["CWE-200".into(), "CWE-311".into()],
        };
        assert_eq!(cp.resource_id, "/sub/rg/sa1");
        assert_eq!(cp.label, "sa1");
        assert_eq!(cp.path_count, 5);
        assert_eq!(cp.cwe_ids.len(), 2);
    }

    #[test]
    fn choke_point_with_empty_cwe_ids() {
        let cp = ChokePoint {
            resource_id: "res-1".into(),
            label: "res-1".into(),
            path_count: 0,
            cwe_ids: vec![],
        };
        assert!(cp.cwe_ids.is_empty());
        assert_eq!(cp.path_count, 0);
    }

    // ── ChokePointReport construction ───────────────────────────────

    #[test]
    fn empty_report() {
        let report = ChokePointReport {
            choke_points: vec![],
            total_paths: 0,
        };
        assert!(report.choke_points.is_empty());
        assert_eq!(report.total_paths, 0);
    }

    #[test]
    fn report_with_multiple_choke_points() {
        let report = ChokePointReport {
            choke_points: vec![
                make_choke_point("/sub/rg/sa1", 10),
                make_choke_point("/sub/rg/kv1", 3),
            ],
            total_paths: 15,
        };
        assert_eq!(report.choke_points.len(), 2);
        assert_eq!(report.total_paths, 15);
        assert_eq!(report.choke_points[0].path_count, 10);
        assert_eq!(report.choke_points[1].path_count, 3);
    }

    // ── Serde roundtrip ─────────────────────────────────────────────

    #[test]
    fn choke_point_serde_roundtrip() {
        let cp = make_choke_point("/sub/rg/sa1", 7);
        let json = serde_json::to_string(&cp).expect("serialize");
        let back: ChokePoint = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back.resource_id, cp.resource_id);
        assert_eq!(back.label, cp.label);
        assert_eq!(back.path_count, cp.path_count);
        assert_eq!(back.cwe_ids, cp.cwe_ids);
    }

    #[test]
    fn report_serde_roundtrip() {
        let report = ChokePointReport {
            choke_points: vec![
                make_choke_point("/sub/rg/sa1", 10),
                make_choke_point("/sub/rg/kv1", 3),
            ],
            total_paths: 15,
        };
        let json = serde_json::to_string(&report).expect("serialize");
        let back: ChokePointReport = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back.choke_points.len(), 2);
        assert_eq!(back.total_paths, 15);
        assert_eq!(back.choke_points[0].path_count, 10);
    }

    #[test]
    fn choke_point_deserialize_from_json_literal() {
        let json = r#"{
            "resource_id": "/sub/rg/vm1",
            "label": "vm1",
            "path_count": 42,
            "cwe_ids": ["CWE-287", "CWE-522"]
        }"#;
        let cp: ChokePoint = serde_json::from_str(json).expect("deserialize");
        assert_eq!(cp.resource_id, "/sub/rg/vm1");
        assert_eq!(cp.path_count, 42);
        assert_eq!(cp.cwe_ids, vec!["CWE-287", "CWE-522"]);
    }

    // ── Clone ───────────────────────────────────────────────────────

    #[test]
    fn choke_point_clone_is_independent() {
        let cp = make_choke_point("/sub/rg/sa1", 5);
        let mut cloned = cp.clone();
        cloned.path_count = 99;
        assert_eq!(cp.path_count, 5);
        assert_eq!(cloned.path_count, 99);
    }

    #[test]
    fn report_clone_is_independent() {
        let report = ChokePointReport {
            choke_points: vec![make_choke_point("/sub/rg/sa1", 5)],
            total_paths: 10,
        };
        let mut cloned = report.clone();
        cloned.total_paths = 999;
        assert_eq!(report.total_paths, 10);
        assert_eq!(cloned.total_paths, 999);
    }

    // ── Debug ───────────────────────────────────────────────────────

    #[test]
    fn choke_point_debug_contains_resource_id() {
        let cp = make_choke_point("/sub/rg/sa1", 5);
        let debug = format!("{:?}", cp);
        assert!(debug.contains("/sub/rg/sa1"));
    }
}
