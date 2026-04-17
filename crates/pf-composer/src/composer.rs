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
    #[tracing::instrument(skip_all, fields(name = %name, step_count = weaknesses.len()))]
    pub fn compose(
        &self,
        name: &str,
        description: &str,
        weaknesses: Vec<(Weakness, KillchainPhase)>,
    ) -> Result<Killchain, CompositionError> {
        tracing::info!("Composing killchain");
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
                expected_resources: vec![],
            };

            // Auto-generate connections between sequential steps
            if let Some(ref prev_id) = prev_step_id {
                let connection = StepConnection {
                    from_step: prev_id.clone(),
                    to_step: step_id.clone(),
                    data_flow: format!("{}_output", prev_id),
                    description: format!("{:?} feeds into {:?}", phase_short_name(&phase), step_id),
                    alternatives: vec![],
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
        let steps = killchain.ordered_steps();
        let missing: Vec<String> = steps
            .iter()
            .filter(|s| s.weakness.terraform_template.is_none())
            .map(|s| s.id.clone())
            .collect();
        if !missing.is_empty() {
            return Err(CompositionError::MissingTemplate(format!(
                "Steps missing templates: {}",
                missing.join(", ")
            )));
        }
        let templates: Vec<&TerraformTemplate> = steps
            .iter()
            .filter_map(|step| step.weakness.terraform_template.as_ref())
            .collect();

        let merger = TemplateMerger::new(&killchain.name);
        merger
            .merge(&templates)
            .map_err(|e| CompositionError::MergeError(e.to_string()))
    }

    /// Validate that a killchain's step ordering is acyclic and has no duplicates
    pub fn validate_ordering(&self, killchain: &Killchain) -> Result<(), CompositionError> {
        let mut visited = std::collections::HashSet::new();
        for step in &killchain.steps {
            if !visited.insert(&step.id) {
                return Err(CompositionError::DependencyCycle(step.id.clone()));
            }
        }
        // Build adjacency map and check all prerequisites exist
        let step_ids: std::collections::HashSet<&str> =
            killchain.steps.iter().map(|s| s.id.as_str()).collect();
        let mut deps: std::collections::HashMap<&str, Vec<&str>> = std::collections::HashMap::new();
        for step in &killchain.steps {
            let entry = deps.entry(step.id.as_str()).or_default();
            for prereq in &step.prerequisites {
                if !step_ids.contains(prereq.as_str()) {
                    return Err(CompositionError::DependencyCycle(format!(
                        "Step '{}' references unknown prerequisite '{}'",
                        step.id, prereq
                    )));
                }
                entry.push(prereq.as_str());
            }
        }
        // DFS cycle detection
        let mut permanent = std::collections::HashSet::new();
        let mut temporary = std::collections::HashSet::new();
        for id in &step_ids {
            if !permanent.contains(id)
                && let Some(cycle_id) = Self::dfs_cycle(id, &deps, &mut temporary, &mut permanent)
            {
                return Err(CompositionError::DependencyCycle(cycle_id));
            }
        }
        Ok(())
    }

    fn dfs_cycle<'a>(
        node: &'a str,
        deps: &std::collections::HashMap<&str, Vec<&'a str>>,
        temporary: &mut std::collections::HashSet<&'a str>,
        permanent: &mut std::collections::HashSet<&'a str>,
    ) -> Option<String> {
        if permanent.contains(node) {
            return None;
        }
        if temporary.contains(node) {
            return Some(node.to_string());
        }
        temporary.insert(node);
        if let Some(neighbors) = deps.get(node) {
            for &dep in neighbors {
                if let Some(cycle_id) = Self::dfs_cycle(dep, deps, temporary, permanent) {
                    return Some(cycle_id);
                }
            }
        }
        temporary.remove(node);
        permanent.insert(node);
        None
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
        let mut w = Weakness::new(name, format!("Test weakness for {cwe}")).with_cwe(cwe);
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

    #[test]
    fn test_validate_ordering_detects_cycle() {
        use pf_types::killchain::Killchain;
        let composer = KillchainComposer::new();
        let mut kc = Killchain::new("cycle-test", "has a cycle");
        kc.add_step(KillchainStep {
            id: "A".into(),
            weakness: make_weakness("CWE-532", "Log"),
            phase: KillchainPhase::InitialAccess,
            prerequisites: vec!["B".into()],
            outputs: vec![],
            order: 1,
            expected_resources: vec![],
        });
        kc.add_step(KillchainStep {
            id: "B".into(),
            weakness: make_weakness("CWE-522", "Cred"),
            phase: KillchainPhase::CredentialAccess,
            prerequisites: vec!["A".into()],
            outputs: vec![],
            order: 2,
            expected_resources: vec![],
        });
        let result = composer.validate_ordering(&kc);
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(err.contains("cycle"), "Expected cycle error, got: {err}");
    }

    // --- P3-error-paths: Error handling tests ---

    #[test]
    fn test_merge_templates_missing_template_errors() {
        let composer = KillchainComposer::new();
        // Create a weakness WITHOUT a terraform template
        let w = Weakness::new("No Template", "Missing TF").with_cwe("CWE-532");
        let kc = composer
            .compose("missing", "test", vec![(w, KillchainPhase::InitialAccess)])
            .unwrap();
        let result = composer.merge_templates(&kc);
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(err.contains("missing") || err.contains("Missing"));
    }

    #[test]
    fn test_default_and_new_produce_equivalent_composer() {
        let c1 = KillchainComposer::new();
        #[allow(clippy::default_constructed_unit_structs)]
        let c2 = KillchainComposer::default();
        // Both should error identically on empty steps
        let r1 = c1.compose("x", "y", vec![]);
        let r2 = c2.compose("x", "y", vec![]);
        assert!(
            r1.is_err() && r2.is_err(),
            "default() and new() should behave identically"
        );
    }

    #[test]
    fn test_validate_ordering_valid_chain() {
        let composer = KillchainComposer::new();
        let kc = composer
            .compose(
                "valid",
                "ok",
                vec![
                    (
                        make_weakness("CWE-532", "Log"),
                        KillchainPhase::InitialAccess,
                    ),
                    (
                        make_weakness("CWE-522", "Cred"),
                        KillchainPhase::CredentialAccess,
                    ),
                ],
            )
            .unwrap();
        assert!(composer.validate_ordering(&kc).is_ok());
    }
}
