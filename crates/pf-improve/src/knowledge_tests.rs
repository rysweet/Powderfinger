//! Extra tests for knowledge module.

use super::*;

fn make_insight(cwe: &str, resource: &str) -> FalseNegativeInsight {
    FalseNegativeInsight {
        cwe_id: cwe.into(),
        resource_type: resource.into(),
        description: format!("{cwe} on {resource}"),
        frequency: 1,
        suggested_fix: "Fix it".into(),
        learned_at: "2026-06-01".into(),
    }
}

fn make_pattern(id: &str) -> LearnedPattern {
    LearnedPattern {
        pattern_id: id.into(),
        description: format!("Pattern {id}"),
        impact_score: 0.1,
        applied_to: vec!["agent-1".into()],
        cycle_id: "cycle-1".into(),
        learned_at: "2026-06-01".into(),
    }
}

#[test]
fn test_empty_knowledge_store() {
    let store = KnowledgeStore::default();
    assert!(store.fn_insights.is_empty());
    assert!(store.learned_patterns.is_empty());
    assert!(store.metadata.is_empty());
}

#[test]
fn test_add_multiple_different_insights() {
    let mut store = KnowledgeStore::default();
    store.add_insight(make_insight("CWE-89", "sql_server"));
    store.add_insight(make_insight("CWE-79", "web_app"));
    store.add_insight(make_insight("CWE-22", "storage"));
    assert_eq!(store.fn_insights.len(), 3);
}

#[test]
fn test_insight_dedup_updates_frequency_and_fix() {
    let mut store = KnowledgeStore::default();
    store.add_insight(make_insight("CWE-89", "sql_server"));

    let updated = FalseNegativeInsight {
        cwe_id: "CWE-89".into(),
        resource_type: "sql_server".into(),
        description: "updated".into(),
        frequency: 1,
        suggested_fix: "Better fix".into(),
        learned_at: "2026-06-02".into(),
    };
    store.add_insight(updated);

    assert_eq!(store.fn_insights.len(), 1);
    assert_eq!(store.fn_insights[0].frequency, 2);
    assert_eq!(store.fn_insights[0].suggested_fix, "Better fix");
}

#[test]
fn test_add_patterns() {
    let mut store = KnowledgeStore::default();
    store.add_pattern(make_pattern("lp-1"));
    store.add_pattern(make_pattern("lp-2"));
    assert_eq!(store.learned_patterns.len(), 2);
}

#[test]
fn test_knowledge_store_serde_roundtrip() {
    let mut store = KnowledgeStore::default();
    store.add_insight(make_insight("CWE-200", "key_vault"));
    store.add_pattern(make_pattern("lp-1"));
    store.metadata.insert("version".into(), "1.0".into());

    let json = serde_json::to_string(&store).unwrap();
    let deser: KnowledgeStore = serde_json::from_str(&json).unwrap();
    assert_eq!(deser.fn_insights.len(), 1);
    assert_eq!(deser.learned_patterns.len(), 1);
    assert_eq!(deser.metadata["version"], "1.0");
}

#[test]
fn test_false_negative_insight_serde_roundtrip() {
    let insight = make_insight("CWE-311", "storage_account");
    let json = serde_json::to_string(&insight).unwrap();
    let deser: FalseNegativeInsight = serde_json::from_str(&json).unwrap();
    assert_eq!(deser.cwe_id, "CWE-311");
    assert_eq!(deser.resource_type, "storage_account");
    assert_eq!(deser.frequency, 1);
}

#[test]
fn test_learned_pattern_serde_roundtrip() {
    let pattern = LearnedPattern {
        pattern_id: "lp-42".into(),
        description: "Improved SQL detection".into(),
        impact_score: 0.25,
        applied_to: vec!["agent-a".into(), "agent-b".into()],
        cycle_id: "cycle-7".into(),
        learned_at: "2026-07-01".into(),
    };
    let json = serde_json::to_string(&pattern).unwrap();
    let deser: LearnedPattern = serde_json::from_str(&json).unwrap();
    assert_eq!(deser.pattern_id, "lp-42");
    assert_eq!(deser.applied_to.len(), 2);
    assert!((deser.impact_score - 0.25).abs() < f64::EPSILON);
}

#[test]
fn test_load_from_nonexistent_dir() {
    let store = KnowledgeStore::load(std::path::Path::new("/nonexistent/dir"));
    // Should return default (empty) store, not panic
    assert!(store.fn_insights.is_empty());
    assert!(store.learned_patterns.is_empty());
}
