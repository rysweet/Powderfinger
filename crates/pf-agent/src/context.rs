//! Investigation context — shared state passed through agent workflows.

use pf_types::weakness::Severity;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Context for a cloud weakness investigation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InvestigationContext {
    pub tenant_id: String,
    pub subscription_ids: Vec<String>,
    pub resource_groups: Vec<String>,
    pub resources: Vec<AzureResource>,
    pub findings: Vec<Finding>,
    pub metadata: HashMap<String, String>,
    pub workflow_id: String,
    pub depth: u32,
}

impl InvestigationContext {
    pub fn new(tenant_id: &str, workflow_id: &str) -> Self {
        Self {
            tenant_id: tenant_id.into(),
            subscription_ids: vec![],
            resource_groups: vec![],
            resources: vec![],
            findings: vec![],
            metadata: HashMap::new(),
            workflow_id: workflow_id.into(),
            depth: 0,
        }
    }

    pub fn add_finding(&mut self, finding: Finding) {
        self.findings.push(finding);
    }

    pub fn findings_by_severity(&self, severity: Severity) -> Vec<&Finding> {
        self.findings
            .iter()
            .filter(|f| f.severity == severity)
            .collect()
    }
}

/// A discovered Azure resource.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AzureResource {
    pub resource_id: String,
    pub resource_type: String,
    pub name: String,
    pub resource_group: String,
    pub location: String,
    pub properties: HashMap<String, serde_json::Value>,
}

/// A weakness finding from investigation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub cwe_id: String,
    pub title: String,
    pub description: String,
    pub severity: Severity,
    pub resource_id: String,
    pub resource_type: String,
    pub evidence: String,
    pub remediation: Option<String>,
    pub confidence: f64,
    pub agent_name: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_new_context() {
        let ctx = InvestigationContext::new("tenant-123", "wf-001");
        assert_eq!(ctx.tenant_id, "tenant-123");
        assert!(ctx.findings.is_empty());
        assert!(ctx.resources.is_empty());
    }

    #[test]
    fn test_add_finding() {
        let mut ctx = InvestigationContext::new("t1", "wf-001");
        ctx.add_finding(Finding {
            id: "f1".into(),
            cwe_id: "CWE-89".into(),
            title: "SQL injection".into(),
            description: "Unparameterized query".into(),
            severity: Severity::Critical,
            resource_id: "/subs/1/rg/db".into(),
            resource_type: "azurerm_mssql_server".into(),
            evidence: "found in config".into(),
            remediation: Some("Use parameterized queries".into()),
            confidence: 0.95,
            agent_name: "vuln-correlator".into(),
        });
        assert_eq!(ctx.findings.len(), 1);
        assert_eq!(ctx.findings_by_severity(Severity::Critical).len(), 1);
        assert_eq!(ctx.findings_by_severity(Severity::Low).len(), 0);
    }
}
