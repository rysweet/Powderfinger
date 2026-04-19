//! Investigation context — shared state passed through agent workflows.

use pf_types::attack::AttackTechnique;
use pf_types::compliance::ComplianceMapping;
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
    /// MITRE ATT&CK techniques resolved from the CWE mapping.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attack_techniques: Vec<AttackTechnique>,
    /// Compliance framework controls mapped from the CWE.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub compliance: Vec<ComplianceMapping>,
}

impl Finding {
    /// Populate `compliance` from the static compliance map if not already set.
    pub fn enrich_compliance(&mut self) {
        if self.compliance.is_empty() {
            self.compliance = pf_cwe::compliance_for_cwe(&self.cwe_id);
        }
    }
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

    fn sample_finding(id: &str, severity: Severity) -> Finding {
        Finding {
            id: id.into(),
            cwe_id: "CWE-89".into(),
            title: "SQL injection".into(),
            description: "Unparameterized query".into(),
            severity,
            resource_id: "/subs/1/rg/db".into(),
            resource_type: "azurerm_mssql_server".into(),
            evidence: "found in config".into(),
            remediation: Some("Use parameterized queries".into()),
            confidence: 0.95,
            agent_name: "vuln-correlator".into(),
            attack_techniques: vec![],
            compliance: vec![],
        }
    }

    #[test]
    fn test_add_finding() {
        let mut ctx = InvestigationContext::new("t1", "wf-001");
        ctx.add_finding(sample_finding("f1", Severity::Critical));
        assert_eq!(ctx.findings.len(), 1);
        assert_eq!(ctx.findings_by_severity(Severity::Critical).len(), 1);
        assert_eq!(ctx.findings_by_severity(Severity::Low).len(), 0);
    }

    #[test]
    fn test_investigation_context_serde_roundtrip() {
        let mut ctx = InvestigationContext::new("t-abc", "wf-42");
        ctx.metadata.insert("env".into(), "staging".into());
        ctx.subscription_ids.push("sub-1".into());
        ctx.resource_groups.push("rg-main".into());
        ctx.add_finding(sample_finding("f1", Severity::High));
        let json = serde_json::to_string(&ctx).unwrap();
        let deser: InvestigationContext = serde_json::from_str(&json).unwrap();
        assert_eq!(deser.tenant_id, "t-abc");
        assert_eq!(deser.findings.len(), 1);
        assert_eq!(deser.metadata["env"], "staging");
        assert_eq!(deser.subscription_ids, vec!["sub-1"]);
    }

    #[test]
    fn test_azure_resource_serde_roundtrip() {
        let r = AzureResource {
            resource_id: "/subs/1/rg/vm".into(),
            resource_type: "Microsoft.Compute/virtualMachines".into(),
            name: "my-vm".into(),
            resource_group: "rg-test".into(),
            location: "eastus".into(),
            properties: HashMap::new(),
        };
        let json = serde_json::to_string(&r).unwrap();
        let deser: AzureResource = serde_json::from_str(&json).unwrap();
        assert_eq!(deser.resource_id, r.resource_id);
        assert_eq!(deser.name, "my-vm");
    }

    #[test]
    fn test_finding_serde_roundtrip() {
        let f = sample_finding("f-round", Severity::Medium);
        let json = serde_json::to_string(&f).unwrap();
        let deser: Finding = serde_json::from_str(&json).unwrap();
        assert_eq!(deser.id, "f-round");
        assert_eq!(deser.severity, Severity::Medium);
        assert_eq!(deser.confidence, 0.95);
    }

    #[test]
    fn test_add_resource_to_context() {
        let mut ctx = InvestigationContext::new("t1", "wf-1");
        ctx.resources.push(AzureResource {
            resource_id: "/subs/1/rg/nsg".into(),
            resource_type: "Microsoft.Network/networkSecurityGroups".into(),
            name: "nsg-open".into(),
            resource_group: "rg-test".into(),
            location: "westus2".into(),
            properties: HashMap::new(),
        });
        assert_eq!(ctx.resources.len(), 1);
        assert_eq!(ctx.resources[0].name, "nsg-open");
    }

    #[test]
    fn test_findings_by_severity_multiple() {
        let mut ctx = InvestigationContext::new("t1", "wf-1");
        ctx.add_finding(sample_finding("f1", Severity::Critical));
        ctx.add_finding(sample_finding("f2", Severity::High));
        ctx.add_finding(sample_finding("f3", Severity::Critical));
        assert_eq!(ctx.findings_by_severity(Severity::Critical).len(), 2);
        assert_eq!(ctx.findings_by_severity(Severity::High).len(), 1);
        assert_eq!(ctx.findings_by_severity(Severity::Medium).len(), 0);
    }

    // --- Compliance enrichment tests ---

    #[test]
    fn finding_compliance_defaults_to_empty() {
        let f = sample_finding("f1", Severity::High);
        assert!(f.compliance.is_empty());
    }

    #[test]
    fn enrich_compliance_populates_known_cwe() {
        let mut f = sample_finding("f1", Severity::High);
        // CWE-89 is in our compliance data
        f.enrich_compliance();
        assert!(
            !f.compliance.is_empty(),
            "CWE-89 should have compliance mappings"
        );
        assert_eq!(f.compliance.len(), 3, "CWE-89 maps to 3 frameworks");
    }

    #[test]
    fn enrich_compliance_is_idempotent() {
        let mut f = sample_finding("f1", Severity::High);
        f.enrich_compliance();
        let first = f.compliance.clone();
        f.enrich_compliance();
        assert_eq!(f.compliance, first, "second enrich should not change data");
    }

    #[test]
    fn enrich_compliance_unknown_cwe_stays_empty() {
        let mut f = sample_finding("f1", Severity::Low);
        f.cwe_id = "CWE-99999".into();
        f.enrich_compliance();
        assert!(f.compliance.is_empty());
    }

    #[test]
    fn finding_with_compliance_serde_roundtrip() {
        let mut f = sample_finding("f-comp", Severity::Medium);
        f.enrich_compliance();
        let json = serde_json::to_string(&f).unwrap();
        let deser: Finding = serde_json::from_str(&json).unwrap();
        assert_eq!(deser.compliance.len(), f.compliance.len());
        assert_eq!(deser.compliance[0].cwe_id, "CWE-89");
    }

    #[test]
    fn finding_without_compliance_omits_field_in_json() {
        let f = sample_finding("f-empty", Severity::Low);
        let json = serde_json::to_string(&f).unwrap();
        assert!(
            !json.contains("compliance"),
            "empty compliance should be skipped"
        );
    }
}
