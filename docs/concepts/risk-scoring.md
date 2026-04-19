# Risk Scoring & Trend Tracking

Powderfinger computes a composite risk score (0–100) for each investigation run and tracks scores over time to detect trends — improving, degrading, or stable. The risk score dashboard provides a visual summary with trend charts.

## Composite Risk Score

The `risk_score` module in `pf-investigate` produces a weighted aggregate score:

| Factor | Weight | Source |
|--------|--------|--------|
| Critical findings | 40% | Finding severity counts |
| High findings | 30% | Finding severity counts |
| Medium findings | 20% | Finding severity counts |
| Low findings | 10% | Finding severity counts |

The score normalizes finding counts against total resources assessed, so a tenant with 1,000 resources and 10 critical findings scores differently from a tenant with 10 resources and 10 critical findings.

## Risk Score Dashboard

The investigation report includes a risk score summary with:

- **Current score** — the composite score for this run
- **Score breakdown** — contribution from each severity tier
- **Resource density** — findings per assessed resource

The score is included in JSON, SARIF, and HTML investigation output. In the HTML report, it appears as a gauge chart at the top of the findings summary.

## Trend Tracking

The `risk_trend` module persists scores to a JSON history file and detects three trend categories:

| Trend | Meaning |
|-------|---------|
| **Improving** | Score decreased over the last N runs |
| **Degrading** | Score increased over the last N runs |
| **Stable** | Score unchanged or oscillating |

This is useful for dashboards and reporting: "Our risk score improved from 72 to 58 over the last 4 weeks."

When combined with [Continuous Validation](continuous-validation.md), trend tracking runs automatically — each `powderfinger watch` iteration records a new score, building a history that surfaces posture drift over time.

## Interpreting Scores

| Score Range | Rating | Meaning |
|-------------|--------|---------|
| 0–20 | Low | Minimal findings relative to resource count |
| 21–50 | Medium | Notable findings that warrant attention |
| 51–75 | High | Significant exposure; prioritize remediation |
| 76–100 | Critical | Severe exposure; immediate action recommended |

## Relationship to Other Analysis

- [Attack Path Graph](attack-path-graph.md) — visual topology; risk score is the numeric summary
- [Choke-Point Analysis](choke-point-analysis.md) — where to fix; risk score measures how bad
- [Continuous Validation](continuous-validation.md) — delta reports track *what changed*; risk trends track *how the score moved*

## See Also

- [Crate Reference — pf-investigate](../reference/crates.md#pf-investigate) for module details
- [How-To: Investigate a Tenant](../howto/investigate-tenant.md) for full investigation workflow
