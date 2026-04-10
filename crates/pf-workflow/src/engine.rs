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

    #[test]
    fn test_workflow_status_variants() {
        assert_ne!(WorkflowStatus::Complete, WorkflowStatus::Failed);
        assert_eq!(WorkflowStatus::Complete, WorkflowStatus::Complete);
    }
}
