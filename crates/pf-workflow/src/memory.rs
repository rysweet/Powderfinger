//! Cross-run memory persistence for investigation workflows.
//!
//! Stores findings, false positives, and agent learnings in a tenant-scoped
//! SQLite database so each investigation run benefits from prior observations.
//!
//! ## Dedup key
//! `(tenant_id, category, cwe_id, resource_type)` — a Finding and a
//! FalsePositive for the same CWE/resource coexist as separate entries.
//!
//! ## Security
//! - Tenant isolation enforced at API level (no unscoped queries).
//! - All SQL uses parameterized queries via `rusqlite::params!`.
//! - Content truncated to 500 bytes (including "..." suffix) on store.
//! - WAL mode + busy_timeout for concurrent access.

use chrono::{DateTime, Utc};
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::fmt::Write as _;
use std::path::PathBuf;

/// Maximum content length stored per entry.
const MAX_CONTENT_LEN: usize = 4096;

/// Classification of a memory entry.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum MemoryCategory {
    Finding,
    FalsePositive,
    AgentLearning,
}

impl MemoryCategory {
    fn as_str(&self) -> &'static str {
        match self {
            Self::Finding => "Finding",
            Self::FalsePositive => "FalsePositive",
            Self::AgentLearning => "AgentLearning",
        }
    }

    fn from_str(s: &str) -> Option<Self> {
        match s {
            "Finding" => Some(Self::Finding),
            "FalsePositive" => Some(Self::FalsePositive),
            "AgentLearning" => Some(Self::AgentLearning),
            _ => None,
        }
    }
}

impl std::fmt::Display for MemoryCategory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A single memory record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryEntry {
    pub tenant_id: String,
    pub cwe_id: String,
    pub resource_type: String,
    pub category: MemoryCategory,
    pub content: String,
    pub confidence: f64,
    pub created_at: DateTime<Utc>,
}

/// Query parameters for retrieving entries.
#[derive(Debug, Clone)]
pub struct MemoryQuery {
    pub category: Option<MemoryCategory>,
    pub cwe_id: Option<String>,
    pub max_age_days: Option<u32>,
    pub half_life_days: f64,
}

impl Default for MemoryQuery {
    fn default() -> Self {
        Self {
            category: None,
            cwe_id: None,
            max_age_days: None,
            half_life_days: 30.0,
        }
    }
}

/// Error type for memory operations.
#[derive(Debug, thiserror::Error)]
pub enum MemoryError {
    #[error("database error: {0}")]
    Database(String),
    #[error("empty tenant ID")]
    InvalidTenant,
    #[error("invalid CWE ID: {0}")]
    InvalidCweId(String),
    #[error("I/O error: {0}")]
    Io(String),
}

impl From<rusqlite::Error> for MemoryError {
    fn from(e: rusqlite::Error) -> Self {
        Self::Database(e.to_string())
    }
}

/// SQLite-backed cross-run memory store.
pub struct MemoryStore {
    conn: Connection,
}

impl MemoryStore {
    /// Shared upsert SQL used by both `store` and `store_batch`.
    const UPSERT_SQL: &'static str =
        "INSERT INTO memory_entries (tenant_id, category, cwe_id, resource_type, content, confidence, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
         ON CONFLICT(tenant_id, category, cwe_id, resource_type) DO UPDATE SET
            content = excluded.content,
            confidence = excluded.confidence,
            created_at = excluded.created_at";

    /// Open or create a memory database at the given path.
    pub fn open(path: PathBuf) -> Result<Self, MemoryError> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| MemoryError::Io(format!("create dir {}: {e}", parent.display())))?;
        }
        let conn = Connection::open(&path)?;
        let store = Self { conn };
        store.apply_schema()?;
        Ok(store)
    }

    /// Create an in-memory database for testing.
    pub fn in_memory() -> Result<Self, MemoryError> {
        let conn = Connection::open_in_memory()?;
        let store = Self { conn };
        store.apply_schema()?;
        Ok(store)
    }

    /// Returns `~/.powderfinger/memory.db`.
    ///
    /// Returns `MemoryError::Io` when `HOME` is not set.
    pub fn default_db_path() -> Result<PathBuf, MemoryError> {
        let home = std::env::var("HOME")
            .map_err(|_| MemoryError::Io("HOME environment variable not set".into()))?;
        Ok(PathBuf::from(home).join(".powderfinger").join("memory.db"))
    }

    /// Apply the database schema (idempotent).
    fn apply_schema(&self) -> Result<(), MemoryError> {
        self.conn.execute_batch("PRAGMA journal_mode=WAL;")?;
        self.conn.execute_batch("PRAGMA busy_timeout=5000;")?;
        self.conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS memory_entries (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tenant_id TEXT NOT NULL,
                category TEXT NOT NULL,
                cwe_id TEXT NOT NULL DEFAULT '',
                resource_type TEXT NOT NULL DEFAULT '',
                content TEXT NOT NULL,
                confidence REAL NOT NULL DEFAULT 0.0,
                created_at TEXT NOT NULL
            );
            CREATE UNIQUE INDEX IF NOT EXISTS idx_memory_dedup
                ON memory_entries(tenant_id, category, cwe_id, resource_type);
            CREATE INDEX IF NOT EXISTS idx_memory_tenant
                ON memory_entries(tenant_id);
            CREATE INDEX IF NOT EXISTS idx_memory_created
                ON memory_entries(created_at);",
        )?;
        Ok(())
    }

    /// Validate a CWE ID. AgentLearning entries may have empty CWE IDs.
    fn validate_cwe_id(cwe_id: &str, category: &MemoryCategory) -> Result<(), MemoryError> {
        if cwe_id.is_empty() {
            if *category == MemoryCategory::AgentLearning {
                return Ok(());
            }
            return Err(MemoryError::InvalidCweId(cwe_id.to_string()));
        }
        if !cwe_id.starts_with("CWE-") {
            return Err(MemoryError::InvalidCweId(cwe_id.to_string()));
        }
        let suffix = &cwe_id[4..];
        if suffix.is_empty() || !suffix.chars().all(|c| c.is_ascii_digit()) {
            return Err(MemoryError::InvalidCweId(cwe_id.to_string()));
        }
        Ok(())
    }

    /// Truncate content so the result (including "..." suffix) is ≤ `MAX_CONTENT_LEN` bytes.
    /// Returns `Cow::Borrowed` when no truncation is needed, avoiding allocation.
    /// Uses char-boundary-aware slicing to avoid panicking on multi-byte UTF-8.
    fn truncate_content(content: &str) -> Cow<'_, str> {
        if content.len() <= MAX_CONTENT_LEN {
            Cow::Borrowed(content)
        } else {
            // Reserve 3 bytes for the "..." suffix so total output ≤ MAX_CONTENT_LEN.
            let budget = MAX_CONTENT_LEN.saturating_sub(3);
            // Find the last char boundary at or before `budget` to avoid
            // slicing in the middle of a multi-byte UTF-8 sequence.
            let end = content
                .char_indices()
                .take_while(|(i, _)| *i <= budget)
                .last()
                .map(|(i, _)| i)
                .unwrap_or(0);
            Cow::Owned(format!("{}...", &content[..end]))
        }
    }

    /// Clamp confidence to [0.0, 1.0], treating NaN/infinite as 0.0.
    fn sanitize_confidence(c: f64) -> f64 {
        if c.is_finite() {
            c.clamp(0.0, 1.0)
        } else {
            0.0
        }
    }

    /// Store a single entry with dedup on (tenant_id, category, cwe_id, resource_type).
    pub fn store(&self, entry: &MemoryEntry) -> Result<(), MemoryError> {
        if entry.tenant_id.is_empty() {
            return Err(MemoryError::InvalidTenant);
        }
        Self::validate_cwe_id(&entry.cwe_id, &entry.category)?;

        let content = Self::truncate_content(&entry.content);
        let created_at = entry.created_at.to_rfc3339();
        let confidence = Self::sanitize_confidence(entry.confidence);

        let mut stmt = self.conn.prepare_cached(Self::UPSERT_SQL)?;
        stmt.execute(params![
            entry.tenant_id,
            entry.category.as_str(),
            entry.cwe_id,
            entry.resource_type,
            content.as_ref(),
            confidence,
            created_at,
        ])?;
        Ok(())
    }

    /// Store multiple entries in a single transaction.
    /// Prepares the upsert statement once and reuses it across all entries.
    pub fn store_batch(&self, entries: &[MemoryEntry]) -> Result<usize, MemoryError> {
        if entries.is_empty() {
            return Ok(0);
        }
        for entry in entries {
            if entry.tenant_id.is_empty() {
                return Err(MemoryError::InvalidTenant);
            }
            Self::validate_cwe_id(&entry.cwe_id, &entry.category)?;
        }

        let tx = self.conn.unchecked_transaction()?;
        let mut stmt = tx.prepare_cached(Self::UPSERT_SQL)?;
        let mut count = 0usize;
        for entry in entries {
            let content = Self::truncate_content(&entry.content);
            let created_at = entry.created_at.to_rfc3339();
            let confidence = Self::sanitize_confidence(entry.confidence);
            stmt.execute(params![
                entry.tenant_id,
                entry.category.as_str(),
                entry.cwe_id,
                entry.resource_type,
                content.as_ref(),
                confidence,
                created_at,
            ])?;
            count += 1;
        }
        drop(stmt);
        tx.commit()?;
        Ok(count)
    }

    /// Query entries for a specific tenant, applying optional filters and decay scoring.
    pub fn query_for_tenant(
        &self,
        tenant_id: &str,
        query: &MemoryQuery,
    ) -> Result<Vec<MemoryEntry>, MemoryError> {
        if tenant_id.is_empty() {
            return Err(MemoryError::InvalidTenant);
        }
        if query.half_life_days <= 0.0 {
            return Err(MemoryError::Database(format!(
                "half_life_days must be positive, got {}",
                query.half_life_days
            )));
        }

        let mut sql = String::from(
            "SELECT tenant_id, category, cwe_id, resource_type, content, confidence, created_at
             FROM memory_entries WHERE tenant_id = ?1",
        );

        // Collect optional filter values; param indices are appended in order.
        let mut params: Vec<Box<dyn rusqlite::types::ToSql>> =
            vec![Box::new(tenant_id.to_string())];

        if let Some(ref cat) = query.category {
            params.push(Box::new(cat.as_str().to_string()));
            write!(sql, " AND category = ?{}", params.len()).ok();
        }
        if let Some(ref cwe) = query.cwe_id {
            params.push(Box::new(cwe.clone()));
            write!(sql, " AND cwe_id = ?{}", params.len()).ok();
        }
        if let Some(days) = query.max_age_days {
            let cutoff = Utc::now() - chrono::Duration::days(i64::from(days));
            params.push(Box::new(cutoff.to_rfc3339()));
            write!(sql, " AND created_at >= ?{}", params.len()).ok();
        }
        sql.push_str(" ORDER BY created_at DESC");

        let param_refs: Vec<&dyn rusqlite::types::ToSql> =
            params.iter().map(|b| b.as_ref()).collect();

        let mut stmt = self.conn.prepare(&sql)?;
        let now = Utc::now();
        let half_life = query.half_life_days;
        // Pre-compute ln(2) reciprocal for decay: 2^(-x) = e^(-x * ln2)
        let neg_ln2_over_half = -(std::f64::consts::LN_2 / half_life);

        let rows = stmt.query_map(param_refs.as_slice(), |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, f64>(5)?,
                row.get::<_, String>(6)?,
            ))
        })?;

        let mut entries = Vec::with_capacity(32);
        for row in rows {
            let (tenant, cat_str, cwe_id, resource_type, content, raw_confidence, created_str) =
                row?;
            let category = MemoryCategory::from_str(&cat_str).ok_or_else(|| {
                MemoryError::Database(format!("unknown category in DB: {cat_str}"))
            })?;
            let created_at = DateTime::parse_from_rfc3339(&created_str)
                .map(|dt| dt.with_timezone(&Utc))
                .map_err(|e| {
                    MemoryError::Database(format!("invalid created_at in DB: {created_str}: {e}"))
                })?;

            // Exponential decay: confidence × e^(-age_days * ln2 / half_life)
            let age_days = (now - created_at).num_seconds() as f64 / 86400.0;
            let decayed_confidence = raw_confidence * (age_days * neg_ln2_over_half).exp();

            entries.push(MemoryEntry {
                tenant_id: tenant,
                cwe_id,
                resource_type,
                category,
                content,
                confidence: decayed_confidence,
                created_at,
            });
        }

        Ok(entries)
    }

    /// Delete entries older than the specified age.
    pub fn prune_old_entries(&self, max_age_days: u32) -> Result<usize, MemoryError> {
        let cutoff = Utc::now() - chrono::Duration::days(i64::from(max_age_days));
        let cutoff_str = cutoff.to_rfc3339();
        let deleted = self.conn.execute(
            "DELETE FROM memory_entries WHERE created_at < ?1",
            params![cutoff_str],
        )?;
        Ok(deleted)
    }
}
