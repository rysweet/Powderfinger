# MITRE ATT&CK Mapping

Powderfinger maps every CWE finding to [MITRE ATT&CK](https://attack.mitre.org/) techniques and tactics, bridging the gap between vulnerability-centric CWE data and adversary-behavior-centric ATT&CK intelligence.

## How It Works

Each CWE in the knowledge graph carries optional ATT&CK technique and tactic mappings. When findings are generated — from the static scanner, LLM agents, or runtime detection — these mappings enrich the output:

1. **CWE → ATT&CK lookup** — The `pf-cwe` knowledge graph stores technique IDs (e.g., `T1078`) and tactic names (e.g., `Initial Access`) for each CWE
2. **Finding enrichment** — During investigation, each finding's CWE is resolved to its ATT&CK mapping
3. **Output embedding** — SARIF, HTML, and JSON outputs include technique/tactic metadata

## Data Model

```rust
pub struct AttackMapping {
    pub technique_id: String,     // e.g., "T1078"
    pub technique_name: String,   // e.g., "Valid Accounts"
    pub tactic: String,           // e.g., "Initial Access"
}
```

Killchain steps also carry ATT&CK data, enabling graph-level views of adversary progression through the ATT&CK matrix.

## Output Formats

### SARIF

ATT&CK data appears in `result.properties.mitre_attack`:

```json
{
  "ruleId": "CWE-522",
  "properties": {
    "mitre_attack": {
      "technique_id": "T1078",
      "technique_name": "Valid Accounts",
      "tactic": "Initial Access"
    }
  }
}
```

### HTML

The HTML report includes ATT&CK technique badges on each finding and a tactic distribution summary.

## Coverage

Not all 959 CWEs have ATT&CK mappings — the mapping exists where MITRE provides a CWE-to-ATT&CK correspondence. Coverage is highest for the MITRE Top 25 and OWASP Top 10 CWEs.

## See Also

- [How-To: MITRE ATT&CK Enrichment](../howto/mitre-attack-enrichment.md) for usage
- [Concept: Compliance Mapping](compliance-mapping.md) for CWE-to-framework control mappings
- [Concept: Architecture](architecture.md) for where ATT&CK fits in the pipeline
- [CLI Reference](../reference/cli.md) for output format options
