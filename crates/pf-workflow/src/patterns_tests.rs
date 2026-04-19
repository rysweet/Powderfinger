use super::*;
use async_trait::async_trait;
use pf_agent::context::InvestigationContext;
use pf_agent::{Agent, AgentError};

#[test]
fn test_patterns_module_accessible() {
    // Compile-time check that pattern functions are accessible
    let ctx = InvestigationContext::new("test", "wf-test");
    assert_eq!(ctx.tenant_id, "test");
}

#[test]
fn test_failed_result_captures_error_in_reasoning() {
    let r = failed_result("test-agent", AgentStatus::Failed, "connection refused");
    assert_eq!(r.agent_name, "test-agent");
    assert_eq!(r.status, AgentStatus::Failed);
    assert_eq!(r.reasoning.as_deref(), Some("connection refused"));
    assert!(r.findings.is_empty());
}

#[test]
fn test_failed_result_timeout() {
    let r = failed_result("slow-agent", AgentStatus::Timeout, "timed out after 5m");
    assert_eq!(r.status, AgentStatus::Timeout);
    assert_eq!(r.reasoning.as_deref(), Some("timed out after 5m"));
}

/// Stub agent that always returns an error.
#[derive(Debug)]
struct AlwaysFailAgent(String);

#[async_trait]
impl Agent for AlwaysFailAgent {
    fn name(&self) -> &str {
        &self.0
    }

    fn role(&self) -> &str {
        "test"
    }

    async fn execute(&self, _ctx: &InvestigationContext) -> Result<AgentResult, AgentError> {
        Err(AgentError::LlmError("simulated LLM failure".into()))
    }
}

#[tokio::test]
async fn test_run_swarm_with_always_erroring_agent_yields_failed_with_reasoning() {
    let agents: Vec<Box<dyn Agent>> = vec![
        Box::new(AlwaysFailAgent("fail-1".into())),
        Box::new(AlwaysFailAgent("fail-2".into())),
    ];
    let mut ctx = InvestigationContext::new("test", "wf-swarm");
    let results = run_swarm(&agents, &mut ctx).await;

    assert_eq!(results.len(), 2);
    for r in &results {
        assert_eq!(r.status, AgentStatus::Failed);
        assert!(
            r.reasoning.is_some(),
            "Failed agent must have reasoning set"
        );
        assert!(
            r.reasoning
                .as_deref()
                .unwrap()
                .contains("simulated LLM failure"),
            "reasoning should contain the error message"
        );
    }
}

#[tokio::test]
async fn test_run_pipeline_with_always_erroring_agent_yields_failed_with_reasoning() {
    let agents: Vec<Box<dyn Agent>> = vec![Box::new(AlwaysFailAgent("fail-pipeline".into()))];
    let mut ctx = InvestigationContext::new("test", "wf-pipe");
    let results = run_pipeline(&agents, &mut ctx).await;

    assert_eq!(results.len(), 1);
    assert_eq!(results[0].status, AgentStatus::Failed);
    assert!(results[0].reasoning.is_some());
}

#[tokio::test]
async fn test_run_hierarchical_with_failing_specialist_pushes_failure() {
    let agents: Vec<Box<dyn Agent>> = vec![
        Box::new(AlwaysFailAgent("lead".into())),
        Box::new(AlwaysFailAgent("specialist-1".into())),
    ];
    let mut ctx = InvestigationContext::new("test", "wf-hier");
    let results = run_hierarchical(&agents, &mut ctx).await;

    // Both lead and specialist should appear (previously specialist was dropped)
    assert_eq!(results.len(), 2);
    for r in &results {
        assert_eq!(r.status, AgentStatus::Failed);
        assert!(r.reasoning.is_some());
    }
}
