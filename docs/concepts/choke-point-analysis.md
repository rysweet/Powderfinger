# Choke-Point Analysis

Choke-point analysis identifies the critical convergence points in an attack graph — resources or paths that multiple attack chains must traverse. Remediating a choke point neutralizes several attack paths at once, making it the highest-leverage action a defender can take.

> **Status: Stub** — The types below are implemented as minimal stubs. The analysis algorithm is not yet wired into the investigation pipeline. Fields and methods will expand as the feature matures.

## Why Choke Points Matter

An investigation run typically produces dozens to hundreds of findings. Not all findings are equally important. A storage account with a single CWE-200 exposure is less urgent than a Key Vault that sits on five independent attack paths from different entry points. The Key Vault is a **choke point**: fixing it collapses five attack chains simultaneously.

Choke-point analysis answers the question: *"If I can only fix three things today, which three eliminate the most risk?"*

## How It Works

```mermaid
graph LR
    Findings[Investigation Findings] --> AG[Attack Graph<br/>build_from_findings]
    AG --> CP[Choke-Point Analysis<br/>identify convergence nodes]
    CP --> Report[ChokePointReport<br/>ranked remediation targets]
    Report --> Dashboard[SARIF / HTML Dashboard]
```

1. **Build the attack graph** — The existing `AttackGraph::from_findings()` collapses findings into resource nodes and attack-step edges.

2. **Identify choke points** — The choke-point analyzer walks the graph to find nodes with high path coverage — resources that appear on many distinct attack paths.

3. **Rank by path count** — Choke points are ordered by `path_count` (descending): the more attack paths a resource sits on, the higher its remediation priority.

4. **Generate report** — A `ChokePointReport` lists choke points in priority order with associated CWE IDs.

## Core Types

### `ChokePoint`

Represents a single convergence node in the attack graph.

```rust
pub struct ChokePoint {
    /// Azure resource ID or logical identifier.
    pub resource_id: String,
    /// Human-readable label.
    pub label: String,
    /// Number of distinct attack paths passing through this resource.
    pub path_count: usize,
    /// CWE IDs associated with findings on this resource.
    pub cwe_ids: Vec<String>,
}
```

### `ChokePointReport`

Aggregates choke-point analysis results for an investigation run.

```rust
pub struct ChokePointReport {
    /// Choke points ordered by descending impact (path_count).
    pub choke_points: Vec<ChokePoint>,
    /// Total attack paths analyzed.
    pub total_paths: usize,
}
```

### `ChokeEdge`

Internal graph edge used during choke-point traversal (`pub(crate)`, not part of the public API).

```rust
pub(crate) struct ChokeEdge {
    pub(crate) from: String,
    pub(crate) to: String,
    pub(crate) weight: f64,
}
```

### Planned Extensions

The following fields are planned but not yet implemented:

- `ChokePoint::fan_in` — alias for `path_count` with graph-theoretic semantics
- `ChokePoint::blast_radius` — downstream resources affected if this node is remediated
- `ChokePoint::severity` — maximum severity across findings on this resource
- `ChokePoint::impact_score` — composite score (0.0–1.0) combining path count, severity, and blast radius
- `ChokePointReport::investigation_id` — link back to the source investigation
- `ChokePointReport::analyzed_at` — timestamp of analysis

## Relationship to Other Modules

| Module | Relationship |
|--------|-------------|
| `attack_graph` | Provides the `AttackGraph` that choke-point analysis will operate on |
| `risk_score` | Complements choke-point analysis — risk score measures *how bad*, choke points tell you *where to fix* |
| `remediation` (pf-workflow) | Will consume choke-point rankings to prioritize remediation plan generation |
| `orchestrator` | Will invoke choke-point analysis after finding merge, before report generation |

## Integration with the Investigation Pipeline

Once fully implemented, choke-point analysis will run as part of the investigation pipeline, after findings are merged and the attack graph is constructed:

```
Static Scanner → Agent Dispatch → Finding Merger → Attack Graph
    → Choke-Point Analysis → Risk Score → Remediation Plan → Report
```

The `ChokePointReport` will be included in the investigation output alongside the `AttackGraph` and `RiskScore`, providing three complementary views of the same findings:

- **Attack Graph**: Visual topology of attack paths
- **Risk Score**: Aggregate numeric risk (0–100) for executive dashboards
- **Choke Points**: Actionable ranked list of where to focus remediation

## Example Output

Given an investigation with 47 findings across 12 resources, a choke-point report would look like:

```json
{
  "choke_points": [
    {
      "resource_id": "/subscriptions/xxx/resourceGroups/prod/providers/Microsoft.KeyVault/vaults/kv-prod-01",
      "label": "kv-prod-01",
      "path_count": 7,
      "cwe_ids": ["CWE-522", "CWE-798", "CWE-311"]
    },
    {
      "resource_id": "/subscriptions/xxx/resourceGroups/prod/providers/Microsoft.Storage/storageAccounts/saprod01",
      "label": "saprod01",
      "path_count": 5,
      "cwe_ids": ["CWE-200", "CWE-732"]
    }
  ],
  "total_paths": 15
}
```

**Interpretation**: Remediating `kv-prod-01` (the Key Vault) would neutralize 7 out of 15 attack paths. It should be the first remediation target.
