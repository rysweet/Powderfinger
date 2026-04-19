# How-To: MITRE ATT&CK Enrichment

View MITRE ATT&CK technique and tactic mappings in investigation output.

## Automatic Enrichment

ATT&CK enrichment is automatic — no extra flags needed. Every finding that maps to a CWE with an ATT&CK correspondence gets enriched:

```bash
powderfinger investigate run <TENANT_ID> --format sarif -O findings.sarif
```

## Viewing ATT&CK Data

### In SARIF Output

ATT&CK technique and tactic appear in `result.properties.mitre_attack`:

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

### In HTML Output

Generate an HTML report to see ATT&CK badges on each finding:

```bash
powderfinger investigate run <TENANT_ID> --format html -O report.html
```

### In Killchain Output

Killchain steps also carry ATT&CK mappings, enabling graph-level views:

```bash
powderfinger compose CWE-287 CWE-200 CWE-284
# Each step shows its ATT&CK technique in the output
```

## Coverage

Not all CWEs have ATT&CK mappings. Coverage is highest for:

- MITRE Top 25 CWEs
- OWASP Top 10 categories
- CWEs commonly associated with cloud attack patterns

## See Also

- [Concept: MITRE ATT&CK Mapping](../concepts/mitre-attack-mapping.md) for the data model
- [Concept: Compliance Mapping](../concepts/compliance-mapping.md) for CWE-to-framework mappings
- [How-To: Compliance Reporting](compliance-reporting.md) for compliance-mapped reports
