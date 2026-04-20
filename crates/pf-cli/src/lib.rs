//! Powderfinger CLI - dynamic killchain generation from CWE descriptions.

pub mod aws_cmd;
pub mod azure_cmd;
pub mod chain_defs;
pub mod commands;
pub mod cost_cmd;
pub mod deploy_cmd;
mod deploy_helpers;
pub mod eval_runner;
pub mod feedback_cmd;
pub mod flashcard_cmd;
pub mod multi_chain_cmd;
pub mod probe_cmd;
pub mod recipe_agent_maps;
pub mod recipe_agents;
pub mod recipe_bash;
pub mod recipe_cmd;
pub mod scan_plan_cmd;
pub mod scan_plan_format;
pub mod scan_plan_normalize;
pub mod semantic_cmd;

#[cfg(test)]
mod tests {
    #[test]
    fn test_generate_known_cwe_succeeds() {
        let result = crate::commands::generate("CWE-79", "azure");
        assert!(result.is_ok(), "generate should succeed for known CWE-79");
    }
}
