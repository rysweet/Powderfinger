//! Workflow engine — executes multi-agent patterns with OTEL instrumentation.

use crate::{WorkflowDef, WorkflowPattern, WorkflowResult, WorkflowStatus};
use pf_agent::Agent;
use pf_agent::context::InvestigationContext;
use pf_otel::spans;
use tracing::Instrument;

/// Execute a workflow definition against a set of agents and context.
pub async fn run_workflow(
    def: &WorkflowDef,
    agents: &[Box<dyn Agent>],
    ctx: &mut InvestigationContext,
) -> WorkflowResult {
    let workflow_id = uuid::Uuid::new_v4().to_string();
    let span = spans::workflow_span(&workflow_id, &def.pattern.to_string(), agents.len());
    let start = std::time::Instant::now();

    let agent_results = match def.pattern {
        WorkflowPattern::Pipeline => {
            super::patterns::run_pipeline(agents, ctx)
                .instrument(span.clone())
                .await
        }
        WorkflowPattern::Debate => {
            super::patterns::run_debate(agents, ctx, def.max_iterations)
                .instrument(span.clone())
                .await
        }
        WorkflowPattern::Swarm => {
            super::patterns::run_swarm(agents, ctx)
                .instrument(span.clone())
                .await
        }
        WorkflowPattern::Hierarchical => {
            super::patterns::run_hierarchical(agents, ctx)
                .instrument(span.clone())
                .await
        }
        WorkflowPattern::MapReduce => {
            super::patterns::run_mapreduce(agents, ctx)
                .instrument(span.clone())
                .await
        }
        WorkflowPattern::Consensus => {
            super::patterns::run_consensus(agents, ctx)
                .instrument(span.clone())
                .await
        }
        WorkflowPattern::Iterative => {
            super::patterns::run_iterative(
                agents,
                ctx,
                def.max_iterations,
                def.convergence_threshold,
            )
            .instrument(span.clone())
            .await
        }
    };

    let duration_ms = start.elapsed().as_millis() as u64;
    let total_cost: f64 = agent_results.iter().map(|r| r.cost_usd).sum();
    let total_tokens: u64 = agent_results.iter().map(|r| r.total_tokens() as u64).sum();
    let merged_findings = super::merge::merge_findings(&agent_results);
    let status = if agent_results
        .iter()
        .all(|r| r.status == pf_agent::result::AgentStatus::Success)
    {
        WorkflowStatus::Complete
    } else if agent_results
        .iter()
        .any(|r| r.status == pf_agent::result::AgentStatus::Success)
    {
        WorkflowStatus::PartialComplete
    } else {
        WorkflowStatus::Failed
    };

    span.record("workflow.status", status.clone() as u32);
    span.record("workflow.total_findings", merged_findings.len() as u64);
    span.record("workflow.duration_ms", duration_ms);

    WorkflowResult {
        workflow_id,
        pattern: def.pattern.clone(),
        agent_results,
        merged_findings,
        total_cost_usd: total_cost,
        total_tokens,
        duration_ms,
        status,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use pf_agent::AgentError;
    use pf_agent::result::{AgentFinding, AgentStatus};
    use pf_types::weakness::Severity;

    #[derive(Debug)]
    struct StubAgent {
        name: String,
        role: String,
        status: AgentStatus,
        findings: Vec<AgentFinding>,
        cost: f64,
        prompt_tokens: u32,
        completion_tokens: u32,
        fail: bool,
    }

    impl StubAgent {
        fn ok(name: &str) -> Self {
            Self {
                name: name.into(),
                role: "stub".into(),
                status: AgentStatus::Success,
                findings: vec![],
                cost: 0.0,
                prompt_tokens: 0,
                completion_tokens: 0,
                fail: false,
            }
        }

        fn failing(name: &str) -> Self {
            Self {
                fail: true,
                ..Self::ok(name)
            }
        }
    }

    #[async_trait]
    impl Agent for StubAgent {
        fn name(&self) -> &str {
            &self.name
        }
        fn role(&self) -> &str {
            &self.role
        }
        async fn execute(
            &self,
            _ctx: &InvestigationContext,
        ) -> Result<pf_agent::result::AgentResult, AgentError> {
            if self.fail {
                return Err(AgentError::LlmError("stub failure".into()));
            }
            let mut r = pf_agent::result::AgentResult::empty(&self.name, "stub-model");
            r.status = self.status.clone();
            r.findings = self.findings.clone();
            r.cost_usd = self.cost;
            r.prompt_tokens = self.prompt_tokens;
            r.completion_tokens = self.completion_tokens;
            Ok(r)
        }
    }

    fn finding(cwe: &str, sev: Severity) -> AgentFinding {
        AgentFinding {
            cwe_id: cwe.into(),
            title: format!("{cwe} title"),
            description: "desc".into(),
            severity: sev,
            resource_id: "/r/1".into(),
            resource_type: "azurerm_storage_account".into(),
            evidence: "ev".into(),
            remediation: None,
            confidence: 0.9,
        }
    }

    fn ctx() -> InvestigationContext {
        InvestigationContext::new("tenant-test", "wf-test")
    }

    #[test]
    fn test_workflow_status_variants() {
        assert_ne!(WorkflowStatus::Complete, WorkflowStatus::Failed);
        assert_eq!(WorkflowStatus::Complete, WorkflowStatus::Complete);
    }

    #[tokio::test]
    async fn test_run_pipeline_all_success() {
        let mut a1 = StubAgent::ok("a1");
        a1.findings = vec![finding("CWE-79", Severity::High)];
        a1.cost = 0.01;
        a1.prompt_tokens = 100;
        a1.completion_tokens = 50;
        let agents: Vec<Box<dyn Agent>> = vec![Box::new(a1), Box::new(StubAgent::ok("a2"))];
        let def = WorkflowDef::pipeline("p", vec!["a1", "a2"]);
        let mut c = ctx();
        let r = run_workflow(&def, &agents, &mut c).await;
        assert_eq!(r.pattern, WorkflowPattern::Pipeline);
        assert_eq!(r.status, WorkflowStatus::Complete);
        assert_eq!(r.agent_results.len(), 2);
        assert!((r.total_cost_usd - 0.01).abs() < 1e-9);
        assert_eq!(r.total_tokens, 150);
        assert!(!r.workflow_id.is_empty());
        assert_eq!(r.merged_findings.len(), 1);
    }

    #[tokio::test]
    async fn test_run_pipeline_all_failed() {
        let agents: Vec<Box<dyn Agent>> = vec![
            Box::new(StubAgent::failing("a1")),
            Box::new(StubAgent::failing("a2")),
        ];
        let def = WorkflowDef::pipeline("p", vec!["a1", "a2"]);
        let mut c = ctx();
        let r = run_workflow(&def, &agents, &mut c).await;
        assert_eq!(r.status, WorkflowStatus::Failed);
        assert_eq!(r.merged_findings.len(), 0);
    }

    #[tokio::test]
    async fn test_run_pipeline_partial_failure_marks_partial() {
        let agents: Vec<Box<dyn Agent>> = vec![
            Box::new(StubAgent::ok("a1")),
            Box::new(StubAgent::failing("a2")),
        ];
        let def = WorkflowDef::pipeline("p", vec!["a1", "a2"]);
        let mut c = ctx();
        let r = run_workflow(&def, &agents, &mut c).await;
        assert_eq!(r.status, WorkflowStatus::PartialComplete);
        assert_eq!(r.agent_results.len(), 2);
    }

    #[tokio::test]
    async fn test_run_swarm_pattern() {
        let agents: Vec<Box<dyn Agent>> = vec![
            Box::new(StubAgent::ok("a1")),
            Box::new(StubAgent::ok("a2")),
            Box::new(StubAgent::ok("a3")),
        ];
        let def = WorkflowDef::swarm("s", vec!["a1", "a2", "a3"]);
        let mut c = ctx();
        let r = run_workflow(&def, &agents, &mut c).await;
        assert_eq!(r.pattern, WorkflowPattern::Swarm);
        assert_eq!(r.status, WorkflowStatus::Complete);
        assert_eq!(r.agent_results.len(), 3);
    }

    #[tokio::test]
    async fn test_run_debate_pattern_three_agents() {
        let agents: Vec<Box<dyn Agent>> = vec![
            Box::new(StubAgent::ok("pro")),
            Box::new(StubAgent::ok("con")),
            Box::new(StubAgent::ok("synth")),
        ];
        let def = WorkflowDef::debate("d", "pro", "con", "synth");
        let mut c = ctx();
        let r = run_workflow(&def, &agents, &mut c).await;
        assert_eq!(r.pattern, WorkflowPattern::Debate);
    }

    #[tokio::test]
    async fn test_run_hierarchical_pattern() {
        let agents: Vec<Box<dyn Agent>> = vec![
            Box::new(StubAgent::ok("lead")),
            Box::new(StubAgent::ok("worker1")),
            Box::new(StubAgent::ok("worker2")),
        ];
        let def = WorkflowDef {
            name: "h".into(),
            pattern: WorkflowPattern::Hierarchical,
            agent_names: vec!["lead".into(), "worker1".into(), "worker2".into()],
            max_iterations: 1,
            convergence_threshold: 0.0,
        };
        let mut c = ctx();
        let r = run_workflow(&def, &agents, &mut c).await;
        assert_eq!(r.pattern, WorkflowPattern::Hierarchical);
    }

    #[tokio::test]
    async fn test_run_mapreduce_pattern() {
        let agents: Vec<Box<dyn Agent>> = vec![
            Box::new(StubAgent::ok("map1")),
            Box::new(StubAgent::ok("map2")),
            Box::new(StubAgent::ok("reduce")),
        ];
        let def = WorkflowDef {
            name: "mr".into(),
            pattern: WorkflowPattern::MapReduce,
            agent_names: vec!["map1".into(), "map2".into(), "reduce".into()],
            max_iterations: 1,
            convergence_threshold: 0.0,
        };
        let mut c = ctx();
        let r = run_workflow(&def, &agents, &mut c).await;
        assert_eq!(r.pattern, WorkflowPattern::MapReduce);
    }

    #[tokio::test]
    async fn test_run_consensus_pattern() {
        let agents: Vec<Box<dyn Agent>> = vec![
            Box::new(StubAgent::ok("v1")),
            Box::new(StubAgent::ok("v2")),
            Box::new(StubAgent::ok("v3")),
        ];
        let def = WorkflowDef {
            name: "c".into(),
            pattern: WorkflowPattern::Consensus,
            agent_names: vec!["v1".into(), "v2".into(), "v3".into()],
            max_iterations: 1,
            convergence_threshold: 0.66,
        };
        let mut c = ctx();
        let r = run_workflow(&def, &agents, &mut c).await;
        assert_eq!(r.pattern, WorkflowPattern::Consensus);
    }

    #[tokio::test]
    async fn test_run_iterative_pattern() {
        let agents: Vec<Box<dyn Agent>> = vec![Box::new(StubAgent::ok("iter"))];
        let def = WorkflowDef {
            name: "i".into(),
            pattern: WorkflowPattern::Iterative,
            agent_names: vec!["iter".into()],
            max_iterations: 2,
            convergence_threshold: 0.5,
        };
        let mut c = ctx();
        let r = run_workflow(&def, &agents, &mut c).await;
        assert_eq!(r.pattern, WorkflowPattern::Iterative);
    }

    #[tokio::test]
    async fn test_workflow_id_is_unique() {
        let agents: Vec<Box<dyn Agent>> = vec![Box::new(StubAgent::ok("a"))];
        let def = WorkflowDef::pipeline("p", vec!["a"]);
        let r1 = run_workflow(&def, &agents, &mut ctx()).await;
        let r2 = run_workflow(&def, &agents, &mut ctx()).await;
        assert_ne!(r1.workflow_id, r2.workflow_id);
    }

    #[tokio::test]
    async fn test_workflow_aggregates_costs_and_tokens() {
        let mut a1 = StubAgent::ok("a1");
        a1.cost = 0.05;
        a1.prompt_tokens = 200;
        a1.completion_tokens = 100;
        let mut a2 = StubAgent::ok("a2");
        a2.cost = 0.03;
        a2.prompt_tokens = 50;
        a2.completion_tokens = 25;
        let agents: Vec<Box<dyn Agent>> = vec![Box::new(a1), Box::new(a2)];
        let def = WorkflowDef::pipeline("p", vec!["a1", "a2"]);
        let r = run_workflow(&def, &agents, &mut ctx()).await;
        assert!((r.total_cost_usd - 0.08).abs() < 1e-9);
        assert_eq!(r.total_tokens, 375);
    }
}
