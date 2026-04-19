//! Span helpers for consistent instrumentation across Powderfinger.
//!
//! Each helper creates a tracing span with standard OTEL attributes.

use tracing::{Span, info_span};

/// Create a span for agent execution.
pub fn agent_span(agent_name: &str, model: &str, workflow_id: &str) -> Span {
    info_span!(
        "agent.execute",
        agent.name = agent_name,
        agent.model = model,
        workflow.id = workflow_id,
        agent.status = tracing::field::Empty,
        agent.findings_count = tracing::field::Empty,
        agent.duration_ms = tracing::field::Empty,
    )
}

/// Create a span for workflow execution.
pub fn workflow_span(workflow_id: &str, pattern: &str, agent_count: usize) -> Span {
    info_span!(
        "workflow.run",
        workflow.id = workflow_id,
        workflow.pattern = pattern,
        workflow.agent_count = agent_count,
        workflow.status = tracing::field::Empty,
        workflow.total_findings = tracing::field::Empty,
        workflow.duration_ms = tracing::field::Empty,
    )
}

/// Create a span for an LLM API call with cost tracking attributes.
pub fn llm_span(provider: &str, model: &str, agent_name: &str) -> Span {
    info_span!(
        "llm.request",
        llm.provider = provider,
        llm.model = model,
        llm.agent = agent_name,
        llm.prompt_tokens = tracing::field::Empty,
        llm.completion_tokens = tracing::field::Empty,
        llm.total_tokens = tracing::field::Empty,
        llm.cost_usd = tracing::field::Empty,
        llm.latency_ms = tracing::field::Empty,
        llm.status = tracing::field::Empty,
    )
}

/// Create a span for a gym evaluation run.
pub fn gym_span(run_id: &str, max_level: u32) -> Span {
    info_span!(
        "gym.run",
        gym.run_id = run_id,
        gym.max_level = max_level,
        gym.passed_levels = tracing::field::Empty,
        gym.cwe_f1 = tracing::field::Empty,
        gym.duration_ms = tracing::field::Empty,
    )
}

/// Create a span for a self-improvement cycle.
pub fn improve_span(cycle_id: &str, target_level: u32) -> Span {
    info_span!(
        "improve.cycle",
        improve.cycle_id = cycle_id,
        improve.target_level = target_level,
        improve.proposals_generated = tracing::field::Empty,
        improve.proposals_applied = tracing::field::Empty,
        improve.score_delta = tracing::field::Empty,
        improve.verdict = tracing::field::Empty,
    )
}

/// Create a span for an investigation of a cloud tenant.
pub fn investigation_span(tenant_id: &str, pattern: &str) -> Span {
    info_span!(
        "investigate.tenant",
        investigate.tenant_id = tenant_id,
        investigate.pattern = pattern,
        investigate.resources_scanned = tracing::field::Empty,
        investigate.findings_count = tracing::field::Empty,
        investigate.critical_count = tracing::field::Empty,
        investigate.duration_ms = tracing::field::Empty,
    )
}

/// Record LLM token usage and cost on the current span.
pub fn record_llm_usage(
    span: &Span,
    prompt_tokens: u32,
    completion_tokens: u32,
    cost_usd: f64,
    latency_ms: u64,
) {
    span.record("llm.prompt_tokens", prompt_tokens);
    span.record("llm.completion_tokens", completion_tokens);
    span.record("llm.total_tokens", prompt_tokens + completion_tokens);
    span.record("llm.cost_usd", cost_usd);
    span.record("llm.latency_ms", latency_ms);
    span.record("llm.status", "ok");
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Install a no-op subscriber so span metadata is available in tests.
    fn with_subscriber<F: FnOnce()>(f: F) {
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_writer(std::io::sink)
            .finish();
        tracing::subscriber::with_default(subscriber, f);
    }

    #[test]
    fn test_agent_span_creation() {
        with_subscriber(|| {
            let span = agent_span("misconfig-auditor", "gpt-4o", "wf-001");
            assert_eq!(span.metadata().map(|m| m.name()), Some("agent.execute"));
        });
    }

    #[test]
    fn test_workflow_span_creation() {
        with_subscriber(|| {
            let span = workflow_span("wf-001", "pipeline", 5);
            assert_eq!(span.metadata().map(|m| m.name()), Some("workflow.run"));
        });
    }

    #[test]
    fn test_llm_span_creation() {
        with_subscriber(|| {
            let span = llm_span("azure-openai", "gpt-4o", "vuln-correlator");
            assert_eq!(span.metadata().map(|m| m.name()), Some("llm.request"));
        });
    }

    #[test]
    fn test_gym_span() {
        with_subscriber(|| {
            let span = gym_span("run-001", 12);
            assert_eq!(span.metadata().map(|m| m.name()), Some("gym.run"));
        });
    }

    #[test]
    fn test_investigation_span() {
        with_subscriber(|| {
            let span = investigation_span("tenant-abc", "pipeline");
            assert_eq!(
                span.metadata().map(|m| m.name()),
                Some("investigate.tenant")
            );
        });
    }
}
