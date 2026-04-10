//! Agent execution result types.

use pf_types::weakness::Severity;
use serde::{Deserialize, Serialize};

/// Result from a single agent execution.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentResult {
    pub agent_name: String,
    pub findings: Vec<AgentFinding>,
    pub confidence: f64,
    pub prompt_tokens: u32,
    pub completion_tokens: u32,
    pub cost_usd: f64,
    pub duration_ms: u64,
    pub model: String,
    pub status: AgentStatus,
    pub reasoning: Option<String>,
}

/// Status of agent execution.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum AgentStatus {
    Success,
    PartialSuccess,
    Failed,
    Timeout,
}

/// A finding produced by an agent.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentFinding {
    pub cwe_id: String,
    pub title: String,
    pub description: String,
    pub severity: Severity,
    pub resource_id: String,
    pub resource_type: String,
    pub evidence: String,
    pub remediation: Option<String>,
    pub confidence: f64,
}

impl AgentResult {
    pub fn empty(agent_name: &str, model: &str) -> Self {
        Self {
            agent_name: agent_name.into(),
            findings: vec![],
            confidence: 0.0,
            prompt_tokens: 0,
            completion_tokens: 0,
            cost_usd: 0.0,
            duration_ms: 0,
            model: model.into(),
            status: AgentStatus::Success,
            reasoning: None,
        }
    }

    pub fn total_tokens(&self) -> u32 {
        self.prompt_tokens + self.completion_tokens
    }

    pub fn critical_findings(&self) -> Vec<&AgentFinding> {
        self.findings
            .iter()
            .filter(|f| f.severity == Severity::Critical)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_empty_result() {
        let r = AgentResult::empty("test-agent", "gpt-4o");
        assert_eq!(r.agent_name, "test-agent");
        assert!(r.findings.is_empty());
        assert_eq!(r.total_tokens(), 0);
    }

    #[test]
    fn test_critical_findings() {
        let mut r = AgentResult::empty("test", "gpt-4o");
        r.findings.push(AgentFinding {
            cwe_id: "CWE-89".into(),
            title: "SQLi".into(),
            description: "test".into(),
            severity: Severity::Critical,
            resource_id: "r1".into(),
            resource_type: "sql".into(),
            evidence: "e".into(),
            remediation: None,
            confidence: 0.9,
        });
        r.findings.push(AgentFinding {
            cwe_id: "CWE-200".into(),
            title: "Info".into(),
            description: "test".into(),
            severity: Severity::Low,
            resource_id: "r2".into(),
            resource_type: "web".into(),
            evidence: "e".into(),
            remediation: None,
            confidence: 0.5,
        });
        assert_eq!(r.critical_findings().len(), 1);
    }
}
