//! Store, query, dedup, batch, and validation tests for `pf_workflow::memory`.

use super::memory::*;
use chrono::{Duration, Utc};

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn sample_entry(tenant: &str, cwe: &str, resource_type: &str) -> MemoryEntry {
    MemoryEntry {
        tenant_id: tenant.into(),
        cwe_id: cwe.into(),
        resource_type: resource_type.into(),
        category: MemoryCategory::Finding,
        content: "Test finding content".into(),
        confidence: 0.85,
        created_at: Utc::now(),
    }
}

fn default_query() -> MemoryQuery {
    MemoryQuery::default()
}

// ---------------------------------------------------------------------------
// Construction tests
// ---------------------------------------------------------------------------

#[test]
fn test_in_memory_store_creates_successfully() {
    let store = MemoryStore::in_memory().expect("in_memory() should succeed");
    let results = store
        .query_for_tenant("any-tenant", &default_query())
        .expect("empty query should succeed");
    assert!(results.is_empty());
}

#[test]
fn test_default_db_path_points_to_powderfinger_dir() {
    let path = MemoryStore::default_db_path();
    let path = path.expect("HOME should be set in test environment");
    let path_str = path.to_string_lossy();
    assert!(
        path_str.contains(".powderfinger"),
        "path should contain .powderfinger, got: {path_str}"
    );
    assert!(
        path_str.ends_with("memory.db"),
        "path should end with memory.db, got: {path_str}"
    );
}

// ---------------------------------------------------------------------------
// Store + retrieve round-trip
// ---------------------------------------------------------------------------

#[test]
fn test_store_and_retrieve_single_entry() {
    let store = MemoryStore::in_memory().unwrap();
    let entry = sample_entry("tenant-abc", "CWE-284", "Microsoft.Storage/storageAccounts");

    store.store(&entry).expect("store should succeed");

    let results = store
        .query_for_tenant("tenant-abc", &default_query())
        .unwrap();
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].tenant_id, "tenant-abc");
    assert_eq!(results[0].cwe_id, "CWE-284");
    assert_eq!(
        results[0].resource_type,
        "Microsoft.Storage/storageAccounts"
    );
    assert_eq!(results[0].category, MemoryCategory::Finding);
    assert_eq!(results[0].content, "Test finding content");
    assert!((results[0].confidence - 0.85).abs() < f64::EPSILON);
}

#[test]
fn test_store_multiple_distinct_entries() {
    let store = MemoryStore::in_memory().unwrap();
    store
        .store(&sample_entry("t1", "CWE-89", "Microsoft.Sql/servers"))
        .unwrap();
    store
        .store(&sample_entry(
            "t1",
            "CWE-284",
            "Microsoft.Storage/storageAccounts",
        ))
        .unwrap();
    store
        .store(&sample_entry("t1", "CWE-311", "Microsoft.KeyVault/vaults"))
        .unwrap();

    let results = store.query_for_tenant("t1", &default_query()).unwrap();
    assert_eq!(results.len(), 3);
}

// ---------------------------------------------------------------------------
// Tenant isolation (SECURITY-CRITICAL)
// ---------------------------------------------------------------------------

#[test]
fn test_tenant_isolation_returns_zero_cross_tenant() {
    let store = MemoryStore::in_memory().unwrap();
    store
        .store(&sample_entry("tenant-A", "CWE-89", "Microsoft.Sql/servers"))
        .unwrap();
    store
        .store(&sample_entry(
            "tenant-B",
            "CWE-284",
            "Microsoft.Storage/storageAccounts",
        ))
        .unwrap();

    let results_a = store
        .query_for_tenant("tenant-A", &default_query())
        .unwrap();
    assert_eq!(results_a.len(), 1, "tenant-A should see only its own entry");
    assert_eq!(results_a[0].cwe_id, "CWE-89");

    let results_b = store
        .query_for_tenant("tenant-B", &default_query())
        .unwrap();
    assert_eq!(results_b.len(), 1, "tenant-B should see only its own entry");
    assert_eq!(results_b[0].cwe_id, "CWE-284");
}

#[test]
fn test_empty_tenant_id_rejected_on_query() {
    let store = MemoryStore::in_memory().unwrap();
    let result = store.query_for_tenant("", &default_query());
    assert!(result.is_err(), "empty tenant_id must be rejected");
    match result.unwrap_err() {
        MemoryError::InvalidTenant => {}
        other => panic!("expected InvalidTenant, got: {other:?}"),
    }
}

#[test]
fn test_empty_tenant_id_rejected_on_store() {
    let store = MemoryStore::in_memory().unwrap();
    let mut entry = sample_entry("", "CWE-89", "Microsoft.Sql/servers");
    entry.tenant_id = String::new();
    let result = store.store(&entry);
    assert!(result.is_err(), "storing with empty tenant_id must fail");
}

#[test]
fn test_nonexistent_tenant_returns_empty() {
    let store = MemoryStore::in_memory().unwrap();
    store
        .store(&sample_entry(
            "real-tenant",
            "CWE-89",
            "Microsoft.Sql/servers",
        ))
        .unwrap();

    let results = store
        .query_for_tenant("nonexistent-tenant", &default_query())
        .unwrap();
    assert!(results.is_empty());
}

// ---------------------------------------------------------------------------
// Dedup on (tenant_id, category, cwe_id, resource_type)
// ---------------------------------------------------------------------------

#[test]
fn test_dedup_same_key_updates_content() {
    let store = MemoryStore::in_memory().unwrap();

    let mut entry1 = sample_entry("t1", "CWE-284", "Microsoft.Storage/storageAccounts");
    entry1.content = "First observation".into();
    entry1.confidence = 0.7;
    store.store(&entry1).unwrap();

    let mut entry2 = sample_entry("t1", "CWE-284", "Microsoft.Storage/storageAccounts");
    entry2.content = "Updated observation".into();
    entry2.confidence = 0.95;
    store.store(&entry2).unwrap();

    let results = store.query_for_tenant("t1", &default_query()).unwrap();
    assert_eq!(results.len(), 1, "dedup should prevent duplicate entries");
    assert_eq!(results[0].content, "Updated observation");
    assert!((results[0].confidence - 0.95).abs() < f64::EPSILON);
}

#[test]
fn test_dedup_different_category_coexists() {
    let store = MemoryStore::in_memory().unwrap();

    let mut finding = sample_entry("t1", "CWE-284", "Microsoft.Storage/storageAccounts");
    finding.category = MemoryCategory::Finding;
    finding.content = "Found vuln".into();
    store.store(&finding).unwrap();

    let mut fp = sample_entry("t1", "CWE-284", "Microsoft.Storage/storageAccounts");
    fp.category = MemoryCategory::FalsePositive;
    fp.content = "Marked as FP".into();
    store.store(&fp).unwrap();

    let results = store.query_for_tenant("t1", &default_query()).unwrap();
    assert_eq!(
        results.len(),
        2,
        "Finding and FalsePositive for same CWE/resource should coexist"
    );
}

#[test]
fn test_dedup_different_tenant_independent() {
    let store = MemoryStore::in_memory().unwrap();

    store
        .store(&sample_entry(
            "t1",
            "CWE-284",
            "Microsoft.Storage/storageAccounts",
        ))
        .unwrap();
    store
        .store(&sample_entry(
            "t2",
            "CWE-284",
            "Microsoft.Storage/storageAccounts",
        ))
        .unwrap();

    let r1 = store.query_for_tenant("t1", &default_query()).unwrap();
    let r2 = store.query_for_tenant("t2", &default_query()).unwrap();
    assert_eq!(r1.len(), 1);
    assert_eq!(r2.len(), 1);
}

// ---------------------------------------------------------------------------
// Decay scoring
// ---------------------------------------------------------------------------

#[test]
fn test_decay_scoring_recent_entry_near_full_confidence() {
    let store = MemoryStore::in_memory().unwrap();
    let entry = sample_entry("t1", "CWE-89", "Microsoft.Sql/servers");
    store.store(&entry).unwrap();

    let query = MemoryQuery {
        half_life_days: 30.0,
        ..default_query()
    };
    let results = store.query_for_tenant("t1", &query).unwrap();
    assert_eq!(results.len(), 1);
    assert!(
        results[0].confidence > 0.8,
        "recent entry confidence should be near original: {}",
        results[0].confidence
    );
}

#[test]
fn test_query_with_max_age_filter() {
    let store = MemoryStore::in_memory().unwrap();

    store
        .store(&sample_entry("t1", "CWE-89", "Microsoft.Sql/servers"))
        .unwrap();

    let mut old_entry = sample_entry("t1", "CWE-284", "Microsoft.Storage/storageAccounts");
    old_entry.created_at = Utc::now() - Duration::days(100);
    store.store(&old_entry).unwrap();

    let query = MemoryQuery {
        max_age_days: Some(30),
        ..default_query()
    };
    let results = store.query_for_tenant("t1", &query).unwrap();
    assert_eq!(
        results.len(),
        1,
        "only recent entry should match 30-day filter"
    );
    assert_eq!(results[0].cwe_id, "CWE-89");
}

// ---------------------------------------------------------------------------
// Query filters
// ---------------------------------------------------------------------------

#[test]
fn test_query_filter_by_category() {
    let store = MemoryStore::in_memory().unwrap();

    let mut f = sample_entry("t1", "CWE-89", "Microsoft.Sql/servers");
    f.category = MemoryCategory::Finding;
    store.store(&f).unwrap();

    let mut fp = sample_entry("t1", "CWE-284", "Microsoft.Storage/storageAccounts");
    fp.category = MemoryCategory::FalsePositive;
    store.store(&fp).unwrap();

    let query = MemoryQuery {
        category: Some(MemoryCategory::Finding),
        ..default_query()
    };
    let results = store.query_for_tenant("t1", &query).unwrap();
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].category, MemoryCategory::Finding);
}

#[test]
fn test_query_filter_by_cwe_id() {
    let store = MemoryStore::in_memory().unwrap();
    store
        .store(&sample_entry("t1", "CWE-89", "Microsoft.Sql/servers"))
        .unwrap();
    store
        .store(&sample_entry(
            "t1",
            "CWE-284",
            "Microsoft.Storage/storageAccounts",
        ))
        .unwrap();

    let query = MemoryQuery {
        cwe_id: Some("CWE-89".into()),
        ..default_query()
    };
    let results = store.query_for_tenant("t1", &query).unwrap();
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].cwe_id, "CWE-89");
}

// ---------------------------------------------------------------------------
// CWE ID validation
// ---------------------------------------------------------------------------

#[test]
fn test_valid_cwe_id_accepted() {
    let store = MemoryStore::in_memory().unwrap();
    let entry = sample_entry("t1", "CWE-89", "Microsoft.Sql/servers");
    assert!(store.store(&entry).is_ok());
}

#[test]
fn test_empty_cwe_id_accepted_for_agent_learning() {
    let store = MemoryStore::in_memory().unwrap();
    let mut entry = sample_entry("t1", "", "");
    entry.category = MemoryCategory::AgentLearning;
    entry.content = "General learning about tenant structure".into();
    assert!(store.store(&entry).is_ok());
}

#[test]
fn test_invalid_cwe_id_rejected() {
    let store = MemoryStore::in_memory().unwrap();
    let entry = sample_entry("t1", "not-a-cwe", "Microsoft.Sql/servers");
    let result = store.store(&entry);
    assert!(result.is_err(), "invalid CWE ID must be rejected");
    match result.unwrap_err() {
        MemoryError::InvalidCweId(id) => assert_eq!(id, "not-a-cwe"),
        other => panic!("expected InvalidCweId, got: {other:?}"),
    }
}

#[test]
fn test_cwe_id_requires_numeric_suffix() {
    let store = MemoryStore::in_memory().unwrap();
    let entry = sample_entry("t1", "CWE-abc", "Microsoft.Sql/servers");
    assert!(store.store(&entry).is_err(), "CWE-abc should be rejected");
}
