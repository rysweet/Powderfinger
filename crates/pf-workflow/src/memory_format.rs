//! Formatting and conversion utilities for memory entries.
//!
//! Extracted from `memory.rs` to keep each module under the 400-line cap.

use std::fmt::Write as _;

use chrono::Utc;

use super::memory::{MemoryCategory, MemoryEntry, MemoryStore};

impl MemoryStore {
    /// Format entries into a prompt-ready string within a character budget.
    ///
    /// Content headings are escaped to prevent prompt injection.
    /// Writes directly to the output buffer to avoid per-entry String allocations.
    pub fn format_for_prompt(entries: &[MemoryEntry], budget_chars: usize) -> String {
        if entries.is_empty() {
            return String::new();
        }

        let mut output = String::with_capacity(budget_chars.min(4096));
        let mut remaining = budget_chars;
        let mut included = 0usize;

        for entry in entries {
            // Estimate line length to avoid formatting if it clearly won't fit.
            // Minimum overhead: "- [] |  | conf=X.XX | \n" ≈ 30 chars + content
            let min_len = 30 + entry.cwe_id.len() + entry.resource_type.len();
            if min_len > remaining {
                break;
            }

            let start = output.len();
            // Escape markdown headings in content to prevent prompt manipulation.
            // Handle both mid-content headings (\n#) and content starting with #.
            let mut safe_content = entry.content.replace("\n#", "\n\\#");
            if safe_content.starts_with('#') {
                safe_content.insert(0, '\\');
            }
            writeln!(
                output,
                "- [{}] {} | {} | conf={:.2} | {}",
                entry.category, entry.cwe_id, entry.resource_type, entry.confidence, safe_content,
            )
            .ok();
            let line_len = output.len() - start;

            if line_len > remaining {
                output.truncate(start);
                break;
            }
            remaining -= line_len;
            included += 1;
        }

        let omitted = entries.len() - included;
        if omitted > 0 {
            let tail = format!("({omitted} entries omitted due to budget)\n");
            if tail.len() <= remaining {
                output.push_str(&tail);
            }
        }

        output
    }

    /// Convert investigation findings into Finding-category memory entries.
    ///
    /// Only creates `MemoryCategory::Finding` entries. FalsePositive and
    /// AgentLearning entries must be created through separate constructors.
    pub fn entries_from_findings(
        tenant_id: &str,
        findings: &[pf_agent::context::Finding],
    ) -> Vec<MemoryEntry> {
        let mut entries = Vec::with_capacity(findings.len());
        for f in findings {
            let content = format!("{}: {}", f.title, f.description);
            entries.push(MemoryEntry {
                tenant_id: tenant_id.to_string(),
                cwe_id: f.cwe_id.clone(),
                resource_type: f.resource_type.clone(),
                category: MemoryCategory::Finding,
                content,
                confidence: f.confidence,
                created_at: Utc::now(),
            });
        }
        entries
    }
}
