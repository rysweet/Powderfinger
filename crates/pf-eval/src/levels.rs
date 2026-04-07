use serde::{Deserialize, Serialize};

/// Progressive evaluation levels for the Powderfinger system
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EvalLevel {
    /// L1: Given CWE-ID → return structured CWE data
    L1CweLookup,
    /// L2: Given description → identify relevant CWE(s)
    L2CweAnalysis,
    /// L3: Given CWE → list Azure resources needed
    L3ResourcePlanning,
    /// L4: Given CWE + resources → specify intentional misconfigurations
    L4MisconfigReasoning,
    /// L5: Given resource plan → produce valid Terraform
    L5TerraformGeneration,
    /// L6: Terraform validates successfully
    L6TemplateValidation,
    /// L7: Deploy one weakness template to Azure
    L7SingleWeaknessDeploy,
    /// L8: Deployed weakness is exploitable as described
    L8WeaknessVerification,
    /// L9: Multiple weaknesses → composed killchain template
    L9KillchainComposition,
    /// L10: Full killchain deploys to Azure
    L10KillchainDeploy,
    /// L11: Killchain steps are executable in sequence
    L11EndToEndValidation,
    /// L12: System produces killchains matching reference descriptions
    L12ReferenceMatch,
}

impl std::fmt::Display for EvalLevel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::L1CweLookup => write!(f, "L1: CWE Lookup"),
            Self::L2CweAnalysis => write!(f, "L2: CWE Analysis"),
            Self::L3ResourcePlanning => write!(f, "L3: Resource Planning"),
            Self::L4MisconfigReasoning => write!(f, "L4: Misconfig Reasoning"),
            Self::L5TerraformGeneration => write!(f, "L5: Terraform Generation"),
            Self::L6TemplateValidation => write!(f, "L6: Template Validation"),
            Self::L7SingleWeaknessDeploy => write!(f, "L7: Single Weakness Deploy"),
            Self::L8WeaknessVerification => write!(f, "L8: Weakness Verification"),
            Self::L9KillchainComposition => write!(f, "L9: Killchain Composition"),
            Self::L10KillchainDeploy => write!(f, "L10: Killchain Deploy"),
            Self::L11EndToEndValidation => write!(f, "L11: End-to-End Validation"),
            Self::L12ReferenceMatch => write!(f, "L12: Reference Match"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_level_ordering() {
        assert!(EvalLevel::L1CweLookup < EvalLevel::L2CweAnalysis);
        assert!(EvalLevel::L11EndToEndValidation < EvalLevel::L12ReferenceMatch);
    }

    #[test]
    fn test_level_display() {
        assert_eq!(format!("{}", EvalLevel::L1CweLookup), "L1: CWE Lookup");
    }
}
