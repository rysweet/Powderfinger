//! TDD tests for `pf_workflow::memory` — cross-run memory persistence.
//!
//! Split into sub-modules to stay under the 400-line module cap:
//! - `memory_tests_store`: store, query, dedup, and validation tests
//! - `memory_tests_format`: format, conversion, prune, serde, and edge-case tests
//!
//! This file holds batch, truncation, and combined-filter tests.

use super::memory::*;
use chrono::Utc;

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
// Content truncation
// ---------------------------------------------------------------------------

#[test]
fn test_content_truncated_at_max_len() {
    let store = MemoryStore::in_memory().unwrap();

    let long_content = "x".repeat(10_000);
    let mut entry = sample_entry("t1", "CWE-89", "Microsoft.Sql/servers");
    entry.content = long_content;
    store.store(&entry).unwrap();

    let results = store.query_for_tenant("t1", &default_query()).unwrap();
    assert_eq!(results.len(), 1);
    assert!(
        results[0].content.len() <= 4096,
        "content should be ≤4096 bytes (including '...'): got {}",
        results[0].content.len()
    );
    assert!(
        results[0].content.ends_with("..."),
        "truncated content should end with '...'"
    );
}

#[test]
fn test_short_content_not_truncated() {
    let store = MemoryStore::in_memory().unwrap();
    let mut entry = sample_entry("t1", "CWE-89", "Microsoft.Sql/servers");
    entry.content = "Short".into();
    store.store(&entry).unwrap();

    let results = store.query_for_tenant("t1", &default_query()).unwrap();
    assert_eq!(results[0].content, "Short");
}

// ---------------------------------------------------------------------------
// Batch operations
// ---------------------------------------------------------------------------

#[test]
fn test_store_batch_writes_all_entries() {
    let store = MemoryStore::in_memory().unwrap();
    let entries = vec![
        sample_entry("t1", "CWE-89", "Microsoft.Sql/servers"),
        sample_entry("t1", "CWE-284", "Microsoft.Storage/storageAccounts"),
        sample_entry("t1", "CWE-311", "Microsoft.KeyVault/vaults"),
    ];

    let count = store.store_batch(&entries).expect("batch should succeed");
    assert_eq!(count, 3);

    let results = store.query_for_tenant("t1", &default_query()).unwrap();
    assert_eq!(results.len(), 3);
}

#[test]
fn test_store_batch_empty_is_noop() {
    let store = MemoryStore::in_memory().unwrap();
    let count = store.store_batch(&[]).expect("empty batch should succeed");
    assert_eq!(count, 0);
}

#[test]
fn test_store_batch_with_dedup() {
    let store = MemoryStore::in_memory().unwrap();

    let mut e1 = sample_entry("t1", "CWE-89", "Microsoft.Sql/servers");
    e1.content = "First".into();
    let mut e2 = sample_entry("t1", "CWE-89", "Microsoft.Sql/servers");
    e2.content = "Second".into();

    let count = store.store_batch(&[e1, e2]).unwrap();
    assert_eq!(count, 2, "batch should report 2 writes (including upsert)");

    let results = store.query_for_tenant("t1", &default_query()).unwrap();
    assert_eq!(results.len(), 1, "dedup should collapse to 1 entry");
    assert_eq!(results[0].content, "Second");
}

#[test]
fn test_query_combines_category_and_cwe_filters() {
    let store = MemoryStore::in_memory().unwrap();

    let mut f1 = sample_entry("t1", "CWE-89", "Microsoft.Sql/servers");
    f1.category = MemoryCategory::Finding;
    store.store(&f1).unwrap();

    let mut f2 = sample_entry("t1", "CWE-89", "Microsoft.Sql/servers");
    f2.category = MemoryCategory::FalsePositive;
    store.store(&f2).unwrap();

    let mut f3 = sample_entry("t1", "CWE-284", "Microsoft.Storage/storageAccounts");
    f3.category = MemoryCategory::Finding;
    store.store(&f3).unwrap();

    let query = MemoryQuery {
        category: Some(MemoryCategory::Finding),
        cwe_id: Some("CWE-89".into()),
        ..default_query()
    };
    let results = store.query_for_tenant("t1", &query).unwrap();
    assert_eq!(
        results.len(),
        1,
        "combined filter should return only Finding+CWE-89"
    );
    assert_eq!(results[0].category, MemoryCategory::Finding);
    assert_eq!(results[0].cwe_id, "CWE-89");
}

// ---------------------------------------------------------------------------
// half_life_days validation
// ---------------------------------------------------------------------------

#[test]
fn test_zero_half_life_days_rejected() {
    let store = MemoryStore::in_memory().unwrap();
    let entry = sample_entry("t1", "CWE-89", "Microsoft.Sql/servers");
    store.store(&entry).unwrap();

    let mut query = default_query();
    query.half_life_days = 0.0;
    let result = store.query_for_tenant("t1", &query);
    assert!(result.is_err(), "half_life_days=0.0 should be rejected");
    let msg = result.unwrap_err().to_string();
    assert!(
        msg.contains("half_life_days must be positive"),
        "error: {msg}"
    );
}

#[test]
fn test_negative_half_life_days_rejected() {
    let store = MemoryStore::in_memory().unwrap();
    let entry = sample_entry("t1", "CWE-89", "Microsoft.Sql/servers");
    store.store(&entry).unwrap();

    let mut query = default_query();
    query.half_life_days = -30.0;
    let result = store.query_for_tenant("t1", &query);
    assert!(
        result.is_err(),
        "negative half_life_days should be rejected"
    );
}

// ---------------------------------------------------------------------------
// NaN / infinite confidence sanitization
// ---------------------------------------------------------------------------

#[test]
fn test_nan_confidence_stored_as_zero() {
    let store = MemoryStore::in_memory().unwrap();
    let mut entry = sample_entry("t1", "CWE-89", "Microsoft.Sql/servers");
    entry.confidence = f64::NAN;
    store.store(&entry).unwrap();

    let results = store.query_for_tenant("t1", &default_query()).unwrap();
    assert_eq!(results.len(), 1);
    assert!(
        results[0].confidence.is_finite(),
        "NaN confidence should be sanitized to finite value"
    );
    assert!(
        results[0].confidence >= 0.0,
        "sanitized NaN confidence should be >= 0.0"
    );
}

#[test]
fn test_infinite_confidence_stored_as_zero() {
    let store = MemoryStore::in_memory().unwrap();
    let mut entry = sample_entry("t1", "CWE-89", "Microsoft.Sql/servers");
    entry.confidence = f64::INFINITY;
    store.store(&entry).unwrap();

    let results = store.query_for_tenant("t1", &default_query()).unwrap();
    assert_eq!(results.len(), 1);
    assert!(
        results[0].confidence.is_finite(),
        "infinite confidence should be sanitized"
    );
}

#[test]
fn test_confidence_clamped_to_unit_range() {
    let store = MemoryStore::in_memory().unwrap();
    let mut entry = sample_entry("t1", "CWE-89", "Microsoft.Sql/servers");
    entry.confidence = 5.0;
    store.store(&entry).unwrap();

    let results = store.query_for_tenant("t1", &default_query()).unwrap();
    // Raw stored value should be clamped to 1.0, but decay may reduce it slightly
    assert!(
        results[0].confidence <= 1.0,
        "confidence should be clamped: got {}",
        results[0].confidence
    );
}

#[test]
fn test_nan_confidence_in_batch_stored_as_zero() {
    let store = MemoryStore::in_memory().unwrap();
    let mut entry = sample_entry("t1", "CWE-89", "Microsoft.Sql/servers");
    entry.confidence = f64::NAN;
    store.store_batch(&[entry]).unwrap();

    let results = store.query_for_tenant("t1", &default_query()).unwrap();
    assert!(
        results[0].confidence.is_finite(),
        "batch NaN confidence should be sanitized"
    );
}
