# How to Set Up OTEL Observability

Powderfinger embeds OpenTelemetry spans across 5 workspace crates. This guide shows how to visualize traces, metrics, and LLM costs.

## Start the Dashboard

Powderfinger includes a Docker Compose configuration for Jaeger:

```bash
# Start Jaeger + OTEL collector
powderfinger dashboard up

# Check status
powderfinger dashboard status

# Stop when done
powderfinger dashboard down
```

Or use the Docker Compose file directly:

```bash
docker compose -f docker/otel-dashboard.yaml up -d
```

## Run with Tracing

Pass the `--otel-endpoint` flag to any command:

```bash
powderfinger --otel-endpoint http://localhost:4317 gym all --max 15

powderfinger --otel-endpoint http://localhost:4317 pipeline nationfirst

powderfinger --otel-endpoint http://localhost:4317 investigate run <tenant-id>
```

## View Traces

Open Jaeger UI at [http://localhost:16686](http://localhost:16686).

Instrumented operations include:

| Crate | Instrumented Functions |
|-------|----------------------|
| pf-agent | `LlmClient::complete`, `AgentTool::execute` |
| pf-workflow | Workflow pattern orchestration |
| pf-investigate | Investigation pipeline, static scanner |
| pf-improve | Improvement loop, gym climbing |
| pf-cli | Top-level command dispatch |

Each span records:

- Duration and status
- CWE IDs and resource types involved
- Error details on failure

## Custom OTEL Configuration

For production use, configure via `TelemetryConfig`:

```rust
use pf_otel::TelemetryConfig;

let config = TelemetryConfig {
    endpoint: "http://your-collector:4317".into(),
    service_name: "powderfinger-prod".into(),
    enable_traces: true,
    enable_metrics: true,
};
```

## Agent Performance Metrics

Investigation runs emit per-agent performance counters — duration, findings produced, success/failure counts — as OTel metrics. These are useful for identifying slow or unreliable agents.

Key metrics:

- `pf.agent.duration_ms` — histogram of per-agent execution time
- `pf.agent.findings_count` — findings produced per agent
- `pf.agent.success` / `pf.agent.failure` — success and failure counters

See [OTel Metrics Reference](../reference/otel-metrics.md) for the full metrics catalog, attributes, and example Prometheus queries.

## Integration with Azure Monitor

Export traces to Azure Monitor by pointing the OTEL collector at your Application Insights ingestion endpoint. Update `docker/otel-dashboard.yaml` to add an Azure Monitor exporter.
