# OTel Agent Metrics Reference

Powderfinger emits OpenTelemetry (OTel) metrics for agent performance, investigation quality, and LLM cost tracking. The `pf-otel` crate instruments spans across the workspace, and `pf-investigate` adds agent-specific performance counters.

## Enabling Metrics

Pass `--otel-endpoint` to any Powderfinger command:

```bash
powderfinger investigate run <TENANT_ID> --otel-endpoint http://localhost:4317
```

Or set the environment variable:

```bash
export OTEL_EXPORTER_OTLP_ENDPOINT=http://localhost:4317
```

See [How-To: Set Up OTEL](../howto/setup-otel.md) for collector and Jaeger setup.

## Agent Performance Metrics

The `agent_metrics` module in `pf-investigate` tracks per-agent statistics during investigation runs:

| Metric | Type | Description |
|--------|------|-------------|
| `pf.agent.duration_ms` | Histogram | Time each agent takes to complete |
| `pf.agent.findings_count` | Counter | Number of findings produced per agent |
| `pf.agent.success` | Counter | Successful agent completions |
| `pf.agent.failure` | Counter | Failed agent completions |
| `pf.agent.timeout` | Counter | Agents that exceeded the timeout |

### Attributes

Each metric carries these OTel attributes:

| Attribute | Example | Description |
|-----------|---------|-------------|
| `agent.name` | `posture-mapper` | Agent card name |
| `agent.pattern` | `swarm` | Investigation pattern used |
| `investigation.id` | `inv-abc123` | Investigation run ID |

## Investigation Metrics

| Metric | Type | Description |
|--------|------|-------------|
| `pf.investigation.total_findings` | Gauge | Total findings after merge |
| `pf.investigation.risk_score` | Gauge | Composite risk score (0–100) |
| `pf.investigation.duration_ms` | Histogram | Total investigation time |
| `pf.investigation.scanner_rules_fired` | Counter | Static scanner rules that produced findings |

## LLM Cost Metrics

| Metric | Type | Description |
|--------|------|-------------|
| `pf.llm.tokens_input` | Counter | Input tokens sent to the LLM |
| `pf.llm.tokens_output` | Counter | Output tokens received from the LLM |
| `pf.llm.cost_usd` | Counter | Estimated cost in USD |
| `pf.llm.requests` | Counter | Total LLM API requests |
| `pf.llm.errors` | Counter | LLM API errors |

### Attributes

| Attribute | Example | Description |
|-----------|---------|-------------|
| `llm.model` | `claude-sonnet-4` | Model name |
| `llm.provider` | `copilot` | API provider |

## Span Hierarchy

```
powderfinger.investigate
  ├── scanner.run
  │   ├── scanner.domain.storage
  │   ├── scanner.domain.identity
  │   └── ...
  ├── agent.dispatch
  │   ├── agent.run[posture-mapper]
  │   ├── agent.run[iam-path-analyst]
  │   └── ...
  ├── finding.merge
  ├── attack_graph.build
  ├── choke_points.analyze
  ├── risk_score.compute
  └── report.generate
```

## Viewing Metrics

### Jaeger (traces)

```bash
powderfinger dashboard up
# Open http://localhost:16686
```

### Prometheus (metrics)

Configure the OTel collector to export to Prometheus, then query:

```promql
# Average agent duration by name
histogram_quantile(0.95, rate(pf_agent_duration_ms_bucket[5m]))

# Agent success rate
rate(pf_agent_success_total[1h]) / (rate(pf_agent_success_total[1h]) + rate(pf_agent_failure_total[1h]))
```

## See Also

- [How-To: Set Up OTEL](../howto/setup-otel.md) for collector configuration
- [Concept: Agentic Failure Visibility](../concepts/agentic-failure-visibility.md) for the `--require-agentic` gate
- [Crate Reference — pf-otel](crates.md#pf-otel) for the instrumentation API
- [Crate Reference — pf-investigate](crates.md#pf-investigate) for the agent metrics module
