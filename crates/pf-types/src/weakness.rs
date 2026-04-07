use serde::{Deserialize, Serialize};

use crate::resource::ResourcePlan;
use crate::terraform::TerraformTemplate;
use crate::validation::ValidationCriterion;

/// Severity level of a weakness
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

/// A CWE-based weakness that can be deployed as infrastructure
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Weakness {
    pub id: String,
    pub cwe_id: Option<String>,
    pub name: String,
    pub description: String,
    pub severity: Severity,
    pub attack_patterns: Vec<String>,
    pub mitre_techniques: Vec<String>,
    pub resource_plan: Option<ResourcePlan>,
    pub terraform_template: Option<TerraformTemplate>,
    pub validation_criteria: Vec<ValidationCriterion>,
    pub tags: Vec<String>,
}

impl Weakness {
    pub fn new(name: impl Into<String>, description: impl Into<String>) -> Self {
        Self {
            id: uuid::Uuid::new_v4().to_string(),
            cwe_id: None,
            name: name.into(),
            description: description.into(),
            severity: Severity::Medium,
            attack_patterns: Vec::new(),
            mitre_techniques: Vec::new(),
            resource_plan: None,
            terraform_template: None,
            validation_criteria: Vec::new(),
            tags: Vec::new(),
        }
    }

    pub fn with_cwe(mut self, cwe_id: impl Into<String>) -> Self {
        self.cwe_id = Some(cwe_id.into());
        self
    }

    pub fn with_severity(mut self, severity: Severity) -> Self {
        self.severity = severity;
        self
    }

    pub fn with_resource_plan(mut self, plan: ResourcePlan) -> Self {
        self.resource_plan = Some(plan);
        self
    }

    pub fn with_terraform(mut self, template: TerraformTemplate) -> Self {
        self.terraform_template = Some(template);
        self
    }

    pub fn is_deployable(&self) -> bool {
        self.terraform_template.is_some() && self.resource_plan.is_some()
    }

    pub fn is_validated(&self) -> bool {
        !self.validation_criteria.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_weakness_builder() {
        let w = Weakness::new("Log Exposure", "Secrets exposed in application logs")
            .with_cwe("CWE-532")
            .with_severity(Severity::High);

        assert_eq!(w.name, "Log Exposure");
        assert_eq!(w.cwe_id, Some("CWE-532".into()));
        assert_eq!(w.severity, Severity::High);
        assert!(!w.is_deployable());
        assert!(!w.is_validated());
    }

    #[test]
    fn test_weakness_serialization() {
        let w = Weakness::new("Test", "Test weakness").with_cwe("CWE-79");
        let json = serde_json::to_string(&w).unwrap();
        let parsed: Weakness = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.name, w.name);
        assert_eq!(parsed.cwe_id, w.cwe_id);
    }

    #[test]
    fn test_severity_ordering() {
        assert!(Severity::Low < Severity::Medium);
        assert!(Severity::Medium < Severity::High);
        assert!(Severity::High < Severity::Critical);
    }
}
