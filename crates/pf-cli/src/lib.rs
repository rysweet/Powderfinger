//! Powderfinger CLI - dynamic killchain generation from CWE descriptions.

pub mod chain_defs;
pub mod commands;
pub mod deploy_cmd;
pub mod eval_runner;
pub mod probe_cmd;

#[cfg(test)]
mod tests {
    #[test]
    fn test_crate_loads() {
        assert!(true);
    }
}
