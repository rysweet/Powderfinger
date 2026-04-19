//! Multi-agent workflow pattern implementations.
//!
//! Each pattern orchestrates agents differently, inspired by how human
//! security teams organize investigation work.

use pf_agent::Agent;
use pf_agent::context::InvestigationContext;
use pf_agent::result::{AgentResult, AgentStatus};
use pf_otel::spans;
use tracing::Instrument;

/// Build an `AgentResult` representing a failed or timed-out agent execution.
///
/// Unlike `AgentResult::empty` followed by manual patching, this captures the
/// error string in `reasoning` so callers downstream (bus, CLI) can surface it.
pub fn failed_result(name: &str, status: AgentStatus, error: &str) -> AgentResult {
    let mut r = AgentResult::empty(name, "unknown");
    r.status = status;
    r.reasoning = Some(error.to_string());
    r
}

/// Pipeline: sequential execution, each agent sees prior agents' findings.
pub async fn run_pipeline(
    agents: &[Box<dyn Agent>],
    ctx: &mut InvestigationContext,
) -> Vec<AgentResult> {
    let mut results = Vec::new();
    for agent in agents {
        let span = spans::agent_span(agent.name(), "pipeline-agent", &ctx.workflow_id);
        match agent.execute(ctx).instrument(span).await {
            Ok(result) => {
                for finding in &result.findings {
                    ctx.add_finding(pf_agent::context::Finding {
                        id: uuid::Uuid::new_v4().to_string(),
                        cwe_id: finding.cwe_id.clone(),
                        title: finding.title.clone(),
                        description: finding.description.clone(),
                        severity: finding.severity.clone(),
                        resource_id: finding.resource_id.clone(),
                        resource_type: finding.resource_type.clone(),
                        evidence: finding.evidence.clone(),
                        remediation: finding.remediation.clone(),
                        confidence: finding.confidence,
                        agent_name: result.agent_name.clone(),
                        attack_techniques: vec![],
                        compliance: vec![],
                    });
                }
                results.push(result);
            }
            Err(e) => {
                tracing::error!(agent = agent.name(), error = %e, "Pipeline agent failed");
                results.push(failed_result(
                    agent.name(),
                    AgentStatus::Failed,
                    &e.to_string(),
                ));
            }
        }
    }
    results
}

/// Debate: adversarial pro/con with synthesis. Expects [pro, con, synthesizer].
pub async fn run_debate(
    agents: &[Box<dyn Agent>],
    ctx: &mut InvestigationContext,
    max_rounds: u32,
) -> Vec<AgentResult> {
    let mut results = Vec::new();
    if agents.len() < 3 {
        tracing::error!("Debate requires ≥3 agents (pro, con, synthesizer)");
        return results;
    }
    let (pro, con, synthesizer) = (&agents[0], &agents[1], &agents[2]);

    for round in 0..max_rounds {
        ctx.metadata
            .insert("debate_round".into(), round.to_string());

        let pro_span = spans::agent_span(pro.name(), "debate-pro", &ctx.workflow_id);
        match pro.execute(ctx).instrument(pro_span).await {
            Ok(pro_result) => {
                ctx.metadata.insert(
                    "pro_argument".into(),
                    pro_result.reasoning.clone().unwrap_or_default(),
                );
                results.push(pro_result);
            }
            Err(e) => {
                tracing::error!(agent = pro.name(), error = %e, "Debate pro agent failed");
                results.push(failed_result(
                    pro.name(),
                    AgentStatus::Failed,
                    &e.to_string(),
                ));
            }
        }

        let con_span = spans::agent_span(con.name(), "debate-con", &ctx.workflow_id);
        match con.execute(ctx).instrument(con_span).await {
            Ok(con_result) => {
                ctx.metadata.insert(
                    "con_argument".into(),
                    con_result.reasoning.clone().unwrap_or_default(),
                );
                results.push(con_result);
            }
            Err(e) => {
                tracing::error!(agent = con.name(), error = %e, "Debate con agent failed");
                results.push(failed_result(
                    con.name(),
                    AgentStatus::Failed,
                    &e.to_string(),
                ));
            }
        }
    }

    let synth_span = spans::agent_span(synthesizer.name(), "debate-synth", &ctx.workflow_id);
    match synthesizer.execute(ctx).instrument(synth_span).await {
        Ok(synth_result) => {
            for finding in &synth_result.findings {
                ctx.add_finding(pf_agent::context::Finding {
                    id: uuid::Uuid::new_v4().to_string(),
                    cwe_id: finding.cwe_id.clone(),
                    title: finding.title.clone(),
                    description: finding.description.clone(),
                    severity: finding.severity.clone(),
                    resource_id: finding.resource_id.clone(),
                    resource_type: finding.resource_type.clone(),
                    evidence: finding.evidence.clone(),
                    remediation: finding.remediation.clone(),
                    confidence: finding.confidence,
                    agent_name: synth_result.agent_name.clone(),
                    attack_techniques: vec![],
                    compliance: vec![],
                });
            }
            results.push(synth_result);
        }
        Err(e) => {
            tracing::error!(agent = synthesizer.name(), error = %e, "Debate synthesizer failed");
            results.push(failed_result(
                synthesizer.name(),
                AgentStatus::Failed,
                &e.to_string(),
            ));
        }
    }

    results
}

/// Swarm: all agents run independently in parallel, findings merged.
/// Limits concurrency to avoid overwhelming the LLM API.
pub async fn run_swarm(
    agents: &[Box<dyn Agent>],
    ctx: &mut InvestigationContext,
) -> Vec<AgentResult> {
    use std::sync::Arc;
    use std::time::Duration;
    let ctx_snapshot = ctx.clone();
    let timeout = Duration::from_secs(300); // 5 minute per-agent timeout
    let semaphore = Arc::new(tokio::sync::Semaphore::new(10));

    let futs: Vec<_> = agents
        .iter()
        .map(|agent| {
            let local_ctx = ctx_snapshot.clone();
            let workflow_id = ctx.workflow_id.clone();
            let agent_name = agent.name().to_string();
            let sem = semaphore.clone();
            async move {
                let _permit = sem.acquire().await.expect("semaphore closed");
                let span = spans::agent_span(&agent_name, "swarm-agent", &workflow_id);
                let result =
                    tokio::time::timeout(timeout, agent.execute(&local_ctx).instrument(span)).await;
                match result {
                    Ok(Ok(r)) => r,
                    Ok(Err(e)) => {
                        tracing::error!(agent = %agent_name, error = %e, "Swarm agent failed");
                        failed_result(&agent_name, AgentStatus::Failed, &e.to_string())
                    }
                    Err(_) => {
                        tracing::error!(agent = %agent_name, "Swarm agent timed out after 5m");
                        failed_result(
                            &agent_name,
                            AgentStatus::Timeout,
                            "Agent timed out after 5m",
                        )
                    }
                }
            }
        })
        .collect();

    let results = futures::future::join_all(futs).await;

    for result in &results {
        for finding in &result.findings {
            ctx.add_finding(pf_agent::context::Finding {
                id: uuid::Uuid::new_v4().to_string(),
                cwe_id: finding.cwe_id.clone(),
                title: finding.title.clone(),
                description: finding.description.clone(),
                severity: finding.severity.clone(),
                resource_id: finding.resource_id.clone(),
                resource_type: finding.resource_type.clone(),
                evidence: finding.evidence.clone(),
                remediation: finding.remediation.clone(),
                confidence: finding.confidence,
                agent_name: result.agent_name.clone(),
                attack_techniques: vec![],
                compliance: vec![],
            });
        }
    }
    results
}

/// Hierarchical: first agent is lead, delegates to remaining specialists.
pub async fn run_hierarchical(
    agents: &[Box<dyn Agent>],
    ctx: &mut InvestigationContext,
) -> Vec<AgentResult> {
    if agents.is_empty() {
        return vec![];
    }
    let lead = &agents[0];
    let specialists = &agents[1..];
    let mut results = Vec::new();

    // Lead agent surveys the landscape
    let lead_span = spans::agent_span(lead.name(), "hier-lead", &ctx.workflow_id);
    match lead.execute(ctx).instrument(lead_span).await {
        Ok(lead_result) => {
            ctx.metadata.insert(
                "lead_assessment".into(),
                lead_result.reasoning.clone().unwrap_or_default(),
            );
            results.push(lead_result);
        }
        Err(e) => {
            tracing::error!(agent = lead.name(), error = %e, "Hierarchical lead agent failed");
            results.push(failed_result(
                lead.name(),
                AgentStatus::Failed,
                &e.to_string(),
            ));
        }
    }

    // Specialists investigate based on lead's assessment
    for specialist in specialists {
        let sp_span = spans::agent_span(specialist.name(), "hier-specialist", &ctx.workflow_id);
        match specialist.execute(ctx).instrument(sp_span).await {
            Ok(result) => {
                for finding in &result.findings {
                    ctx.add_finding(pf_agent::context::Finding {
                        id: uuid::Uuid::new_v4().to_string(),
                        cwe_id: finding.cwe_id.clone(),
                        title: finding.title.clone(),
                        description: finding.description.clone(),
                        severity: finding.severity.clone(),
                        resource_id: finding.resource_id.clone(),
                        resource_type: finding.resource_type.clone(),
                        evidence: finding.evidence.clone(),
                        remediation: finding.remediation.clone(),
                        confidence: finding.confidence,
                        agent_name: result.agent_name.clone(),
                        attack_techniques: vec![],
                        compliance: vec![],
                    });
                }
                results.push(result);
            }
            Err(e) => {
                tracing::error!(agent = specialist.name(), error = %e, "Specialist failed");
                results.push(failed_result(
                    specialist.name(),
                    AgentStatus::Failed,
                    &e.to_string(),
                ));
            }
        }
    }
    results
}

/// MapReduce: partition resources, investigate partitions in parallel, reduce.
pub async fn run_mapreduce(
    agents: &[Box<dyn Agent>],
    ctx: &mut InvestigationContext,
) -> Vec<AgentResult> {
    // Partition by resource groups
    let rgs = ctx.resource_groups.clone();
    let mut all_results = Vec::new();

    if rgs.is_empty() {
        // No partitioning possible — fall back to pipeline
        return run_pipeline(agents, ctx).await;
    }

    for rg in &rgs {
        let mut partition_ctx = ctx.clone();
        partition_ctx.resource_groups = vec![rg.clone()];
        partition_ctx.resources.retain(|r| r.resource_group == *rg);
        partition_ctx
            .metadata
            .insert("partition".into(), rg.clone());

        for agent in agents {
            let span = spans::agent_span(agent.name(), "mapreduce-map", &ctx.workflow_id);
            match agent.execute(&partition_ctx).instrument(span).await {
                Ok(result) => all_results.push(result),
                Err(e) => {
                    tracing::error!(agent = agent.name(), partition = %rg, error = %e, "MapReduce agent failed");
                    all_results.push(failed_result(
                        agent.name(),
                        AgentStatus::Failed,
                        &e.to_string(),
                    ));
                }
            }
        }
    }

    // Reduce: merge all partition findings into main context
    for result in &all_results {
        for finding in &result.findings {
            ctx.add_finding(pf_agent::context::Finding {
                id: uuid::Uuid::new_v4().to_string(),
                cwe_id: finding.cwe_id.clone(),
                title: finding.title.clone(),
                description: finding.description.clone(),
                severity: finding.severity.clone(),
                resource_id: finding.resource_id.clone(),
                resource_type: finding.resource_type.clone(),
                evidence: finding.evidence.clone(),
                remediation: finding.remediation.clone(),
                confidence: finding.confidence,
                agent_name: result.agent_name.clone(),
                attack_techniques: vec![],
                compliance: vec![],
            });
        }
    }

    all_results
}

/// Consensus: all agents vote on findings, keep those with quorum.
pub async fn run_consensus(
    agents: &[Box<dyn Agent>],
    ctx: &mut InvestigationContext,
) -> Vec<AgentResult> {
    // Run all agents independently (like swarm), consensus filtering in merge
    run_swarm(agents, ctx).await
}

/// Iterative: re-run agents until convergence or max iterations.
pub async fn run_iterative(
    agents: &[Box<dyn Agent>],
    ctx: &mut InvestigationContext,
    max_iter: u32,
    _convergence: f64,
) -> Vec<AgentResult> {
    let mut all_results = Vec::new();
    let mut prev_count = 0usize;

    for iteration in 0..max_iter {
        ctx.metadata
            .insert("iteration".into(), iteration.to_string());
        let round_results = run_pipeline(agents, ctx).await;
        let new_findings = ctx.findings.len();
        all_results.extend(round_results);

        // Check convergence: no new findings
        if new_findings == prev_count {
            tracing::info!(iteration, "Iterative workflow converged");
            break;
        }
        prev_count = new_findings;
    }

    all_results
}

#[cfg(test)]
#[path = "patterns_tests.rs"]
mod tests;
