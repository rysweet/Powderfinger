//! pf-workflow — Multi-agent workflow patterns for cloud investigation.
//!
//! Implements Pipeline, Debate, Swarm, Hierarchical, MapReduce, Consensus,
//! and Iterative patterns inspired by how human security teams organize work.

pub mod bus;
pub mod e2e;
pub mod engine;
pub mod memory;
pub mod memory_extract;
pub mod memory_format;
pub mod merge;
pub mod patterns;
pub mod remediation;

use pf_agent::result::AgentResult;
use serde::{Deserialize, Serialize};

/// Supported multi-agent workflow patterns.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum WorkflowPattern {
    Pipeline,
    Debate,
    Swarm,
    Hierarchical,
    MapReduce,
    Consensus,
    Iterative,
}

impl std::fmt::Display for WorkflowPattern {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Pipeline => write!(f, "pipeline"),
            Self::Debate => write!(f, "debate"),
            Self::Swarm => write!(f, "swarm"),
            Self::Hierarchical => write!(f, "hierarchical"),
            Self::MapReduce => write!(f, "map-reduce"),
            Self::Consensus => write!(f, "consensus"),
            Self::Iterative => write!(f, "iterative"),
        }
    }
}

/// Result from a complete workflow execution.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkflowResult {
    pub workflow_id: String,
    pub pattern: WorkflowPattern,
    pub agent_results: Vec<AgentResult>,
    pub merged_findings: Vec<pf_agent::context::Finding>,
    pub total_cost_usd: f64,
    pub total_tokens: u64,
    pub duration_ms: u64,
    pub status: WorkflowStatus,
}

/// Status of workflow completion.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum WorkflowStatus {
    Complete,
    PartialComplete,
    Failed,
    Converged,
}

/// A workflow definition — which pattern, which agents, what config.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkflowDef {
    pub name: String,
    pub pattern: WorkflowPattern,
    pub agent_names: Vec<String>,
    pub max_iterations: u32,
    pub convergence_threshold: f64,
}

impl WorkflowDef {
    pub fn pipeline(name: &str, agents: Vec<&str>) -> Self {
        Self {
            name: name.into(),
            pattern: WorkflowPattern::Pipeline,
            agent_names: agents.into_iter().map(String::from).collect(),
            max_iterations: 1,
            convergence_threshold: 0.0,
        }
    }

    pub fn debate(name: &str, pro: &str, con: &str, synthesizer: &str) -> Self {
        Self {
            name: name.into(),
            pattern: WorkflowPattern::Debate,
            agent_names: vec![pro.into(), con.into(), synthesizer.into()],
            max_iterations: 3,
            convergence_threshold: 0.8,
        }
    }

    pub fn swarm(name: &str, agents: Vec<&str>) -> Self {
        Self {
            name: name.into(),
            pattern: WorkflowPattern::Swarm,
            agent_names: agents.into_iter().map(String::from).collect(),
            max_iterations: 1,
            convergence_threshold: 0.0,
        }
    }
}

#[cfg(test)]
#[path = "lib_tests.rs"]
mod lib_tests;

#[cfg(test)]
#[path = "memory_tests.rs"]
mod memory_tests;

#[cfg(test)]
#[path = "memory_tests_store.rs"]
mod memory_tests_store;

#[cfg(test)]
#[path = "memory_tests_format.rs"]
mod memory_tests_format;

#[cfg(test)]
#[path = "memory_extract_tests.rs"]
mod memory_extract_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pattern_display() {
        assert_eq!(WorkflowPattern::Pipeline.to_string(), "pipeline");
        assert_eq!(WorkflowPattern::Debate.to_string(), "debate");
        assert_eq!(WorkflowPattern::MapReduce.to_string(), "map-reduce");
    }

    #[test]
    fn test_pipeline_def() {
        let def = WorkflowDef::pipeline("scan", vec!["scanner", "analyzer", "reporter"]);
        assert_eq!(def.pattern, WorkflowPattern::Pipeline);
        assert_eq!(def.agent_names.len(), 3);
        assert_eq!(def.max_iterations, 1);
    }

    #[test]
    fn test_debate_def() {
        let def = WorkflowDef::debate("validate", "exploit-analyst", "defense-analyst", "verdict");
        assert_eq!(def.pattern, WorkflowPattern::Debate);
        assert_eq!(def.agent_names.len(), 3);
        assert_eq!(def.max_iterations, 3);
    }

    #[test]
    fn test_swarm_def() {
        let def = WorkflowDef::swarm("parallel-scan", vec!["a1", "a2", "a3", "a4"]);
        assert_eq!(def.pattern, WorkflowPattern::Swarm);
        assert_eq!(def.agent_names.len(), 4);
    }
}
