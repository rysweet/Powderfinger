# CWE and OWASP Coverage

Powderfinger integrates three major security frameworks to provide comprehensive weakness coverage.

## CWE Knowledge Graph

The `pf-cwe` crate maintains a knowledge graph of **959 CWEs** — the full MITRE CWE Research Concepts list (View 1000). These are organized by:

- **Weakness families**: 23 categories (injection, access-control, cryptography, memory, authentication, input-validation, resource-management, error-handling, configuration, information-disclosure, etc.)
- **Severity levels**: Critical, High, Medium, Low
- **Platform applicability**: Azure-specific resource mappings (237 CWEs with Azure resource type mappings)
- **ATT&CK techniques**: Bidirectional mapping via `technique_to_cwe()`
- **Hierarchy**: Full parent/child relationships from MITRE (Pillar → Class → Base → Variant)

### Coverage Tiers

| Tier | Count | Description |
|------|-------|-------------|
| Catalog | 959 | Full MITRE CWE Research Concepts — metadata, hierarchy, categories |
| Terrain | 223 | Azure resource planning rules for Terraform deployment |
| Scanner | 230 | Static property-based detection rules (20 resource domains) |
| Agent | 23+ | LLM-detectable via investigation agents |

### Terrain Coverage

Of the 959 CWEs in the knowledge graph, **223** have direct terrain rules that map to specific Azure resource configurations. The terrain rule catalog is split across multiple modules to stay within the 400-line limit:

- `catalog/mod.rs` — 9 foundational CWEs
- `catalog/ext.rs` through `catalog/ext11c.rs` — Extended CWE coverage

### Static Scanner Coverage

The investigation system includes **230 CWE-specific scanner rules** across **20 resource domains**:

- Core: SQL, Storage, Network, Identity, Crypto
- Platform: Containers, API Management, Messaging, Monitoring, Key Vault
- Data: Cosmos DB, Web Apps, Caching, IAM, Logic Apps, AKS
- Gap modules (`scanner_rules_gap1`–`gap6`) close the terrain↔scanner coverage gap for an additional 134 CWEs.

Run `powderfinger cwe-coverage` for a live, authoritative coverage snapshot across all four tiers.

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

## OWASP Benchmark v1.2

Powderfinger integrates the full OWASP Benchmark v1.2 — **2,740 test cases** across 11 CWE categories:

| CWE | Category | Test Cases | True Positives | False Positives |
|-----|----------|-----------|----------------|-----------------|
| CWE-22 | Path Traversal | 268 | 133 | 135 |
| CWE-78 | Command Injection | 251 | 126 | 125 |
| CWE-79 | Cross-Site Scripting | 455 | 246 | 209 |
| CWE-89 | SQL Injection | 504 | 272 | 232 |
| CWE-90 | LDAP Injection | 59 | 32 | 27 |
| CWE-327 | Weak Crypto | 246 | 152 | 94 |
| CWE-328 | Weak Hash | 236 | 129 | 107 |
| CWE-330 | Weak Random | 493 | 275 | 218 |
| CWE-501 | Trust Boundary | 83 | 35 | 48 |
| CWE-614 | Secure Cookie | 67 | 36 | 31 |
| CWE-643 | XPath Injection | 35 | 15 | 20 |

Query test cases via the CLI:

```bash
# Full summary
powderfinger owasp benchmark all

# Search by CWE
powderfinger owasp benchmark CWE-89

# Search by category name
powderfinger owasp benchmark "SQL injection"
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
