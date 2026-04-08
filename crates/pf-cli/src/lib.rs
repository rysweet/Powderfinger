//! Powderfinger CLI - dynamic killchain generation from CWE descriptions.

pub mod chain_defs;
pub mod commands;
pub mod deploy_cmd;
pub mod eval_runner;
pub mod flashcard_cmd;
pub mod multi_chain_cmd;
pub mod probe_cmd;
pub mod recipe_agents;
pub mod recipe_cmd;

#[cfg(test)]
mod tests {
    #[test]
    fn test_crate_loads() {
        assert!(true);
    }
}
