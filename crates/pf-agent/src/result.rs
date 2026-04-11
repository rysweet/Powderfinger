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

    fn sample_finding(cwe: &str, severity: Severity) -> AgentFinding {
        AgentFinding {
            cwe_id: cwe.into(),
            title: format!("{cwe} finding"),
            description: "test".into(),
            severity,
            resource_id: "r1".into(),
            resource_type: "sql".into(),
            evidence: "e".into(),
            remediation: None,
            confidence: 0.9,
        }
    }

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
        r.findings
            .push(sample_finding("CWE-89", Severity::Critical));
        r.findings.push(sample_finding("CWE-200", Severity::Low));
        assert_eq!(r.critical_findings().len(), 1);
    }

    #[test]
    fn test_agent_result_serde_roundtrip() {
        let mut r = AgentResult::empty("roundtrip", "gpt-4o-mini");
        r.prompt_tokens = 100;
        r.completion_tokens = 50;
        r.cost_usd = 0.002;
        r.duration_ms = 1500;
        r.reasoning = Some("Used CWE analysis".into());
        r.findings.push(sample_finding("CWE-79", Severity::High));
        let json = serde_json::to_string(&r).unwrap();
        let deser: AgentResult = serde_json::from_str(&json).unwrap();
        assert_eq!(deser.agent_name, "roundtrip");
        assert_eq!(deser.total_tokens(), 150);
        assert_eq!(deser.findings.len(), 1);
        assert_eq!(deser.reasoning.as_deref(), Some("Used CWE analysis"));
    }

    #[test]
    fn test_agent_finding_serde_roundtrip() {
        let f = AgentFinding {
            cwe_id: "CWE-287".into(),
            title: "Auth bypass".into(),
            description: "Missing auth check".into(),
            severity: Severity::Critical,
            resource_id: "/subs/1/web".into(),
            resource_type: "webapp".into(),
            evidence: "no auth middleware".into(),
            remediation: Some("Add auth middleware".into()),
            confidence: 0.85,
        };
        let json = serde_json::to_string(&f).unwrap();
        let deser: AgentFinding = serde_json::from_str(&json).unwrap();
        assert_eq!(deser.cwe_id, "CWE-287");
        assert_eq!(deser.remediation.as_deref(), Some("Add auth middleware"));
    }

    #[test]
    fn test_agent_status_serde_all_variants() {
        for status in [
            AgentStatus::Success,
            AgentStatus::PartialSuccess,
            AgentStatus::Failed,
            AgentStatus::Timeout,
        ] {
            let json = serde_json::to_string(&status).unwrap();
            let deser: AgentStatus = serde_json::from_str(&json).unwrap();
            assert_eq!(deser, status);
        }
    }

    #[test]
    fn test_total_tokens_with_values() {
        let mut r = AgentResult::empty("tok", "gpt-4o");
        r.prompt_tokens = 500;
        r.completion_tokens = 200;
        assert_eq!(r.total_tokens(), 700);
    }
}
