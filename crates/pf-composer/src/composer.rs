use pf_types::killchain::{Killchain, KillchainPhase, KillchainStep, StepConnection};
use pf_types::terraform::TerraformTemplate;
use pf_types::weakness::Weakness;
use thiserror::Error;

use crate::merger::TemplateMerger;

#[derive(Error, Debug)]
pub enum CompositionError {
    #[error("No steps provided")]
    EmptySteps,
    #[error("Step '{0}' has no terraform template")]
    MissingTemplate(String),
    #[error("Dependency cycle detected involving step '{0}'")]
    DependencyCycle(String),
    #[error("Merge error: {0}")]
    MergeError(String),
}

/// Composes individual weakness templates into a multi-step killchain
pub struct KillchainComposer;

impl KillchainComposer {
    pub fn new() -> Self {
        Self
    }

    /// Compose a killchain from ordered weaknesses
    pub fn compose(
        &self,
        name: &str,
        description: &str,
        weaknesses: Vec<(Weakness, KillchainPhase)>,
    ) -> Result<Killchain, CompositionError> {
        if weaknesses.is_empty() {
            return Err(CompositionError::EmptySteps);
        }

        let mut killchain = Killchain::new(name, description);
        let mut prev_step_id: Option<String> = None;

        for (order, (weakness, phase)) in weaknesses.into_iter().enumerate() {
            let step_id = format!("step-{}", order + 1);
            let step = KillchainStep {
                id: step_id.clone(),
                weakness,
                phase: phase.clone(),
                prerequisites: prev_step_id.iter().cloned().collect(),
                outputs: vec![format!("{}_output", step_id)],
                order: (order + 1) as u32,
            };

            // Auto-generate connections between sequential steps
            if let Some(ref prev_id) = prev_step_id {
                let connection = StepConnection {
                    from_step: prev_id.clone(),
                    to_step: step_id.clone(),
                    data_flow: format!("{}_output", prev_id),
                    description: format!("{:?} feeds into {:?}", phase_short_name(&phase), step_id),
                };
                killchain.add_connection(connection);
            }

            killchain.add_step(step);
            prev_step_id = Some(step_id);
        }

        Ok(killchain)
    }

    /// Merge all step templates into a combined killchain template
    pub fn merge_templates(
        &self,
        killchain: &Killchain,
    ) -> Result<TerraformTemplate, CompositionError> {
        let templates: Vec<&TerraformTemplate> = killchain
            .ordered_steps()
            .iter()
            .filter_map(|step| step.weakness.terraform_template.as_ref())
            .collect();

        if templates.is_empty() {
            return Err(CompositionError::MissingTemplate(killchain.name.clone()));
        }

        let merger = TemplateMerger::new(&killchain.name);
        merger
            .merge(&templates)
            .map_err(|e| CompositionError::MergeError(e.to_string()))
    }

    /// Validate that a killchain's step ordering is acyclic
    pub fn validate_ordering(&self, killchain: &Killchain) -> Result<(), CompositionError> {
        let mut visited = std::collections::HashSet::new();
        for step in &killchain.steps {
            if !visited.insert(&step.id) {
                return Err(CompositionError::DependencyCycle(step.id.clone()));
            }
        }
        Ok(())
    }
}

impl Default for KillchainComposer {
    fn default() -> Self {
        Self::new()
    }
}

fn phase_short_name(phase: &KillchainPhase) -> &str {
    match phase {
        KillchainPhase::Reconnaissance => "recon",
        KillchainPhase::InitialAccess => "initial-access",
        KillchainPhase::Execution => "execution",
        KillchainPhase::Persistence => "persistence",
        KillchainPhase::PrivilegeEscalation => "privesc",
        KillchainPhase::DefenseEvasion => "defense-evasion",
        KillchainPhase::CredentialAccess => "cred-access",
        KillchainPhase::Discovery => "discovery",
        KillchainPhase::LateralMovement => "lateral-movement",
        KillchainPhase::Collection => "collection",
        KillchainPhase::Exfiltration => "exfiltration",
        KillchainPhase::Impact => "impact",
        KillchainPhase::Custom(_) => "custom",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_weakness(cwe: &str, name: &str) -> Weakness {
        let mut w = Weakness::new(name, &format!("Test weakness for {cwe}")).with_cwe(cwe);
        w.terraform_template = Some(TerraformTemplate::new(format!(
            "# Template for {cwe}\nresource \"azurerm_resource_group\" \"{cwe}\" {{}}"
        )));
        w
    }

    #[test]
    fn test_compose_single_step() {
        let composer = KillchainComposer::new();
        let kc = composer
            .compose(
                "single",
                "test",
                vec![(
                    make_weakness("CWE-532", "Log Exposure"),
                    KillchainPhase::InitialAccess,
                )],
            )
            .unwrap();

        assert_eq!(kc.step_count(), 1);
        assert!(kc.connections.is_empty());
    }

    #[test]
    fn test_compose_multi_step_chain() {
        let composer = KillchainComposer::new();
        let kc = composer
            .compose(
                "chain",
                "multi-step test",
                vec![
                    (
                        make_weakness("CWE-532", "Log Exposure"),
                        KillchainPhase::InitialAccess,
                    ),
                    (
                        make_weakness("CWE-522", "Weak Credentials"),
                        KillchainPhase::CredentialAccess,
                    ),
                    (
                        make_weakness("CWE-269", "Privilege Mgmt"),
                        KillchainPhase::PrivilegeEscalation,
                    ),
                    (
                        make_weakness("CWE-94", "Code Injection"),
                        KillchainPhase::Execution,
                    ),
                ],
            )
            .unwrap();

        assert_eq!(kc.step_count(), 4);
        assert_eq!(kc.connections.len(), 3);
        assert_eq!(
            kc.cwe_ids(),
            vec!["CWE-532", "CWE-522", "CWE-269", "CWE-94"]
        );
    }

    #[test]
    fn test_compose_empty_fails() {
        let composer = KillchainComposer::new();
        assert!(composer.compose("empty", "test", vec![]).is_err());
    }

    #[test]
    fn test_merge_templates() {
        let composer = KillchainComposer::new();
        let kc = composer
            .compose(
                "merge-test",
                "test",
                vec![
                    (
                        make_weakness("CWE-532", "Log Exposure"),
                        KillchainPhase::InitialAccess,
                    ),
                    (
                        make_weakness("CWE-522", "Weak Creds"),
                        KillchainPhase::CredentialAccess,
                    ),
                ],
            )
            .unwrap();

        let merged = composer.merge_templates(&kc).unwrap();
        assert!(merged.main_tf.contains("CWE-532"));
        assert!(merged.main_tf.contains("CWE-522"));
    }
}
