# CWE and OWASP Coverage

Powderfinger integrates three major security frameworks to provide comprehensive weakness coverage.

## CWE Knowledge Graph

The `pf-cwe` crate maintains a knowledge graph of **215 CWEs** organized by:

- **Weakness families**: Grouped by root cause (injection, auth, crypto, etc.)
- **Severity levels**: Critical, High, Medium, Low
- **Platform applicability**: Azure-specific resource mappings
- **ATT&CK techniques**: Bidirectional mapping via `technique_to_cwe()`

### Terrain Coverage

Of the 215 CWEs in the knowledge graph, **100+** have direct terrain rules that map to specific Azure resource configurations. The terrain rule catalog is split across multiple modules to stay within the 400-line limit:

- `catalog/mod.rs` — 9 foundational CWEs
- `catalog/ext.rs` through `catalog/ext11c.rs` — Extended CWE coverage

## OWASP Top 10:2025

Powderfinger provides **100% coverage** of the OWASP Top 10:2025 categories:

| Category | CWEs Covered | Description |
|----------|-------------|-------------|
| A01:2025 | CWE-284, CWE-269 | Broken Access Control |
| A02:2025 | CWE-327, CWE-311 | Cryptographic Failures |
| A03:2025 | CWE-79, CWE-89, CWE-78 | Injection |
| A04:2025 | CWE-200, CWE-532 | Insecure Design |
| A05:2025 | CWE-16, CWE-611 | Security Misconfiguration |
| A06:2025 | CWE-1104 | Vulnerable and Outdated Components |
| A07:2025 | CWE-287, CWE-522 | Identification and Authentication Failures |
| A08:2025 | CWE-502 | Software and Data Integrity Failures |
| A09:2025 | CWE-778 | Security Logging and Monitoring Failures |
| A10:2025 | CWE-918 | Server-Side Request Forgery |

Use the CLI to explore coverage:

```bash
# Show OWASP Top 10 coverage
powderfinger owasp top10

# Show detailed coverage statistics
powderfinger owasp coverage

# List benchmark test cases for a category
powderfinger owasp list
```

## MITRE ATT&CK Mapping

CWEs are mapped to ATT&CK techniques for killchain phase assignment:

| ATT&CK Phase | Example Techniques | Mapped CWEs |
|---------------|-------------------|-------------|
| Initial Access | T1190, T1078 | CWE-79, CWE-89, CWE-522 |
| Execution | T1059, T1203 | CWE-78, CWE-94 |
| Persistence | T1098, T1136 | CWE-269, CWE-284 |
| Privilege Escalation | T1068, T1548 | CWE-269, CWE-250 |
| Credential Access | T1552, T1555 | CWE-522, CWE-798, CWE-532 |
| Discovery | T1087, T1082 | CWE-200, CWE-538 |
| Collection | T1530, T1119 | CWE-311, CWE-312 |
| Exfiltration | T1567, T1048 | CWE-918, CWE-319 |

The `technique_to_cwe()` function in `pf-cwe` enables bidirectional lookup between ATT&CK techniques and CWE IDs.

## Scenario Keywords

The natural language scenario resolver maps **96 concept keywords** to CWE combinations:

```bash
# Example keywords that resolve to CWEs:
# "SQL injection"     → CWE-89
# "XSS"               → CWE-79
# "privilege escalation" → CWE-269
# "credential theft"  → CWE-522, CWE-798
# "data exfiltration" → CWE-200, CWE-311
```

Use `powderfinger scenario "your description" -a resolve` to see what CWEs a narrative maps to.
