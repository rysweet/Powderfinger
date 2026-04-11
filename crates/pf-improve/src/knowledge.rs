//! Knowledge persistence — learned patterns and false-negative insights.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;

/// Persistent knowledge store for investigation improvement.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct KnowledgeStore {
    pub fn_insights: Vec<FalseNegativeInsight>,
    pub learned_patterns: Vec<LearnedPattern>,
    pub metadata: HashMap<String, String>,
}

/// Insight about a recurring false negative pattern.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FalseNegativeInsight {
    pub cwe_id: String,
    pub resource_type: String,
    pub description: String,
    pub frequency: u32,
    pub suggested_fix: String,
    pub learned_at: String,
}

/// A pattern that successfully improved detection.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LearnedPattern {
    pub pattern_id: String,
    pub description: String,
    pub impact_score: f64,
    pub applied_to: Vec<String>,
    pub cycle_id: String,
    pub learned_at: String,
}

impl KnowledgeStore {
    pub fn save(&self, dir: &Path) -> Result<(), String> {
        std::fs::create_dir_all(dir)
            .map_err(|e| format!("Cannot create {}: {e}", dir.display()))?;

        let insights_path = dir.join("fn-insights.json");
        let json = serde_json::to_string_pretty(&self.fn_insights)
            .map_err(|e| format!("Serialize error: {e}"))?;
        std::fs::write(&insights_path, json).map_err(|e| format!("Write error: {e}"))?;

        let patterns_path = dir.join("learned-patterns.json");
        let json = serde_json::to_string_pretty(&self.learned_patterns)
            .map_err(|e| format!("Serialize error: {e}"))?;
        std::fs::write(&patterns_path, json).map_err(|e| format!("Write error: {e}"))?;

        Ok(())
    }

    pub fn load(dir: &Path) -> Self {
        let mut store = Self::default();

        let insights_path = dir.join("fn-insights.json");
        if let Ok(data) = std::fs::read_to_string(&insights_path)
            && let Ok(insights) = serde_json::from_str(&data)
        {
            store.fn_insights = insights;
        }

        let patterns_path = dir.join("learned-patterns.json");
        if let Ok(data) = std::fs::read_to_string(&patterns_path)
            && let Ok(patterns) = serde_json::from_str(&data)
        {
            store.learned_patterns = patterns;
        }

        store
    }

    pub fn add_insight(&mut self, insight: FalseNegativeInsight) {
        // Update frequency if same CWE+resource already known
        if let Some(existing) = self
            .fn_insights
            .iter_mut()
            .find(|i| i.cwe_id == insight.cwe_id && i.resource_type == insight.resource_type)
        {
            existing.frequency += 1;
            existing.suggested_fix = insight.suggested_fix;
        } else {
            self.fn_insights.push(insight);
        }
    }

    pub fn add_pattern(&mut self, pattern: LearnedPattern) {
        self.learned_patterns.push(pattern);
    }
}

#[cfg(test)]
#[path = "knowledge_tests.rs"]
mod knowledge_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_knowledge_store_save_load() {
        let tmp = std::env::temp_dir().join("pf-knowledge-test");
        let _ = std::fs::remove_dir_all(&tmp);

        let mut store = KnowledgeStore::default();
        store.add_insight(FalseNegativeInsight {
            cwe_id: "CWE-89".into(),
            resource_type: "azurerm_mssql_server".into(),
            description: "SQL injection missed".into(),
            frequency: 1,
            suggested_fix: "Add SQL audit check".into(),
            learned_at: "2026-01-01".into(),
        });
        store.add_pattern(LearnedPattern {
            pattern_id: "lp-1".into(),
            description: "Added SQL rule".into(),
            impact_score: 0.15,
            applied_to: vec!["misconfig-auditor".into()],
            cycle_id: "cycle-1".into(),
            learned_at: "2026-01-01".into(),
        });

        store.save(&tmp).unwrap();
        let loaded = KnowledgeStore::load(&tmp);
        assert_eq!(loaded.fn_insights.len(), 1);
        assert_eq!(loaded.learned_patterns.len(), 1);
        assert_eq!(loaded.fn_insights[0].cwe_id, "CWE-89");

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_insight_dedup() {
        let mut store = KnowledgeStore::default();
        let insight = FalseNegativeInsight {
            cwe_id: "CWE-79".into(),
            resource_type: "web_app".into(),
            description: "XSS missed".into(),
            frequency: 1,
            suggested_fix: "Add XSS check".into(),
            learned_at: "2026-01-01".into(),
        };
        store.add_insight(insight.clone());
        store.add_insight(insight);
        assert_eq!(store.fn_insights.len(), 1);
        assert_eq!(store.fn_insights[0].frequency, 2);
    }
}
