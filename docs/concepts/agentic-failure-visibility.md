# Agentic Failure Visibility

Agentic failure visibility ensures that when LLM-powered investigation agents fail, those failures are surfaced clearly rather than silently swallowed.

## The Problem

In a multiagent investigation, individual agents may fail due to LLM errors, rate limits, timeouts, or malformed responses. Without explicit failure tracking, these failures are invisible — the investigation completes with fewer findings than expected, but nothing reports the gap.

## The Solution

Powderfinger tracks agent completion status via the `AgentStatus` enum:

```rust
pub enum AgentStatus {
    Success,
    Failed { error: String },
    Timeout,
    Skipped,
}
```

Every `AgentComplete` message on the investigation bus carries a `status` and optional `error` field. The orchestrator aggregates these into a summary:

```
Agent Status Summary:
  ✅ 24/29 agents succeeded (82.8%)
  ❌ 3 agents failed
  ⏱  2 agents timed out
```

## The `--require-agentic` CI Gate

In CI, use `--require-agentic` to enforce a minimum agent success rate:

```bash
powderfinger investigate run <TENANT_ID> --require-agentic 80
```

This exits non-zero if fewer than 80% of agents succeed, preventing silently degraded investigations from being treated as passing.

**Exit codes:**

| Code | Meaning |
|------|---------|
| 0 | Investigation completed, agent success rate ≥ threshold |
| 1 | Investigation completed, agent success rate < threshold |
| 2+ | Investigation itself failed |

## When to Use

- **CI pipelines** — gate on `--require-agentic 80` to catch agent regressions
- **Production monitoring** — alert when the success rate drops below a threshold
- **Development** — identify which agents are flaky or hitting rate limits

## See Also

- [How-To: Investigate a Tenant](../howto/investigate-tenant.md) for the full investigation workflow
- [CLI Reference — investigate](../reference/cli.md#investigate) for all investigate options
- [Concept: Architecture](architecture.md) for the agent dispatch model
- [End-to-End Walkthrough](../tutorials/walkthrough.md) for a guided demo
