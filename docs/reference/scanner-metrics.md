# Scanner Metrics: Precision / Recall / F1

`powderfinger scanner metrics` measures how well the static scanner
(`pf-investigate::scanner::StaticScanner`) does against a corpus of tagged
Azure resource benchmark cases modeled on the OWASP Benchmark v1.2 format.

## Usage

```bash
# Plain text table (default)
powderfinger scanner metrics

# GitHub-flavored markdown
powderfinger scanner metrics --format markdown

# JSON for downstream tooling
powderfinger scanner metrics --format json --output metrics.json

# Use a custom corpus
powderfinger scanner metrics --corpus ./my-benchmark.json
```

## Corpus discovery

The command searches, in order:

1. `$POWDERFINGER_BENCHMARK_CORPUS` (if set)
2. `./data/owasp-benchmark/benchmark-v1.2.json`
3. `./data/owasp-benchmark/cases.json`
4. `./tests/fixtures/benchmark-subset.json` (the curated fallback shipped
   with the repo — a small set of hand-written cases used when the full
   OWASP Benchmark v1.2 corpus is not on disk)

## Corpus schema

```jsonc
{
  "version": "string",
  "source": "string",
  "cases": [
    {
      "id": "BenchmarkTest00001",
      "expected_cwes": ["CWE-284"],
      "resources": [
        {
          "resource_id": "...",
          "resource_type": "Microsoft.Storage/storageAccounts",
          "name": "...",
          "resource_group": "...",
          "location": "eastus",
          "properties": { "allowBlobPublicAccess": true }
        }
      ]
    }
  ]
}
```

`expected_cwes` is the ground truth — the set of CWEs a perfect scanner
should flag for the case. An empty list marks a clean case.

## Methodology

For every case we run the static scanner, collect the distinct `cwe_id`
values from the returned findings, and compare against `expected_cwes`:

| Bucket | Condition                                              |
| ------ | ------------------------------------------------------ |
| TP     | `cwe ∈ expected_cwes ∧ cwe ∈ flagged_cwes`              |
| FP     | `cwe ∉ expected_cwes ∧ cwe ∈ flagged_cwes`              |
| FN     | `cwe ∈ expected_cwes ∧ cwe ∉ flagged_cwes`              |

Counts are accumulated per CWE across all cases, then:

- `precision = tp / (tp + fp)`
- `recall    = tp / (tp + fn)`
- `F1        = 2 · precision · recall / (precision + recall)`

Divisions by zero are defined as `0.0`. Results are sorted by F1
descending, then by CWE id ascending.

## Interpreting F1

- **F1 ≈ 1.0** — the rule fires on every case that should trigger it,
  and only on those cases. Aim for this on well-understood CWEs that map
  cleanly to a single Azure property.
- **High precision, low recall** — the rule is conservative. Look for
  additional resource-type patterns or relaxed checks.
- **High recall, low precision** — the rule is over-eager. Tighten the
  property predicate or the `resource_type_patterns`.
- **F1 = 0.0 with TP = 0** — either no matching rule exists, or the
  benchmark cases do not exercise the rule at all. Inspect FN / FP
  separately before making a change.

## Known limitations

1. **Benchmark coverage is not uniform.** The curated fallback fixture
   covers only a handful of CWEs (storage misconfiguration + hardcoded
   credentials). Metrics computed from it are indicative, not definitive.
2. **Per-case granularity.** We count a TP/FP/FN once per `(case, CWE)`,
   not once per finding. A rule that fires three times on the same case
   is still one TP.
3. **No severity weighting.** Every CWE contributes equally regardless of
   criticality.
4. **OWASP Benchmark is Java source-centric.** Mapping Java test cases to
   Azure resource shapes is approximate; the curated subset models the
   vulnerability pattern rather than the original Java call site.
5. **Missing CWEs are silent.** If a CWE appears in neither
   `expected_cwes` nor any flagged finding, it does not appear in the
   output. Use `powderfinger cwe-coverage` for rule-presence analysis.

## See also

- `crates/pf-investigate/src/metrics.rs` — implementation
- `crates/pf-eval/src/benchmark_index.rs` — OWASP Benchmark v1.2 test
  ranges used for cross-referencing
- `tests/fixtures/benchmark-subset.json` — curated fallback corpus
