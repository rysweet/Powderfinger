# Security Requirements Review: Powderfinger v2 Competitive Features

**Parent**: [Architecture Design](competitive-features-v2.md) | [API Design](api-design-v2.md)
**Issues**: #218, #219, #220, #221, #222
**Date**: 2026-04-18
**Status**: Security review — must be addressed before implementation

---

## 1. Scope

This review covers security requirements, threat model, and hardening recommendations for all 5 competitive features proposed in the v2 roadmap. It is organized by:

- **Cross-cutting security requirements** (apply to all features)
- **Per-feature threat analysis** (STRIDE-aligned)
- **Implementation security checklist**

The review is based on the architecture design, API specification, and analysis of existing security patterns in the codebase (HCL escaping in pf-terraform, IMDS/az auth in pf-shift-left, filesystem-based catalog, etc.).

---

## 2. Threat Model Context

Powderfinger is a security tool that:

1. **Generates intentionally vulnerable infrastructure** (red team) — the tool's output is dangerous by design
2. **Scans and reports on real Azure environments** (blue team) — findings may contain sensitive resource identifiers
3. **Integrates with Microsoft Defender for Cloud** — uses bearer tokens from Azure IMDS/CLI
4. **Runs as a CLI tool** — local execution with user's ambient cloud credentials

**Trust boundaries**:

```
┌─────────────────────────────────────────────────────────┐
│  User's machine (trusted)                               │
│  ┌──────────┐  ┌──────────┐  ┌──────────────────────┐  │
│  │ pf-cli   │→ │ pf-shift │→ │ Azure Defender API   │  │
│  │ dashboard │  │ -left    │  │ (semi-trusted)       │  │
│  └──────────┘  └──────────┘  └──────────────────────┘  │
│       ↕              ↕                                   │
│  ┌──────────┐  ┌──────────┐  ┌──────────────────────┐  │
│  │ Local    │  │ Terraform│→ │ Cloud providers       │  │
│  │ SQLite   │  │ CLI      │  │ (Azure/AWS/GCP)       │  │
│  └──────────┘  └──────────┘  └──────────────────────┘  │
│       ↕                                                  │
│  ┌──────────┐                                           │
│  │ SARIF    │  ← Input from external scanners           │
│  │ files    │    (untrusted)                             │
│  └──────────┘                                           │
└─────────────────────────────────────────────────────────┘
```

**Key threat actors**:
- **Malicious SARIF input**: Crafted SARIF files imported into the dashboard
- **Compromised finding data**: Adversary manipulates investigation findings to hide real vulnerabilities
- **Network listener exposure**: Dashboard server accidentally bound to 0.0.0.0
- **Credential leakage**: Cloud credentials or tokens appearing in logs, outputs, or Terraform state
- **Template injection**: Attacker-controlled CWE descriptions injected into Terraform HCL

---

## 3. Cross-Cutting Security Requirements

### SEC-01: Input Validation at Trust Boundaries

**Requirement**: All data crossing trust boundaries must be validated before processing.

| Trust Boundary | Data Flow | Validation Required |
|---|---|---|
| SARIF import (dashboard) | External file → SQLite | JSON schema validation, field length limits, UTF-8 validation |
| CLI flags | User input → query params | Regex validation for IDs (CWE, ATT&CK, control IDs) |
| Event Grid webhook | External HTTP → investigation | Existing auth validation (preserve) |
| Terraform output | terraform CLI → HashMap | Redact sensitive values before logging |
| Cloud API responses | az/aws/gcp → findings | Resource ID format validation |

**Implementation**:
```rust
// Validation helpers (add to pf-types or pf-workflow)
fn validate_cwe_id(id: &str) -> bool {
    // CWE-[0-9]+
    id.starts_with("CWE-") && id[4..].chars().all(|c| c.is_ascii_digit())
}

fn validate_attack_technique_id(id: &str) -> bool {
    // T[0-9]{4}(.[0-9]{3})?
    lazy_static! {
        static ref RE: Regex = Regex::new(r"^T\d{4}(\.\d{3})?$").unwrap();
    }
    RE.is_match(id)
}

fn validate_control_id(id: &str) -> bool {
    // Non-empty, alphanumeric + hyphens + dots, max 20 chars
    !id.is_empty() && id.len() <= 20
        && id.chars().all(|c| c.is_alphanumeric() || c == '-' || c == '.')
}
```

### SEC-02: No Sensitive Data in Logs or Output

**Requirement**: Cloud credentials, bearer tokens, and Terraform state secrets must never appear in:
- Log output (tracing spans, eprintln)
- SARIF findings
- Dashboard database
- Graph visualization output

**Current gap**: `terraform output -json` in `pf-deployer/src/terraform_cli.rs:66-97` parses all outputs into a `HashMap<String, Value>` without redaction. Multi-cloud support (#222) will add AWS/GCP credentials to the same path.

**Implementation**:
```rust
// In pf-deployer: redact known sensitive keys
const SENSITIVE_OUTPUT_KEYS: &[&str] = &[
    "password", "secret", "key", "token", "connection_string",
    "access_key", "secret_key", "private_key",
];

fn redact_terraform_output(outputs: &mut HashMap<String, Value>) {
    for key in outputs.keys().cloned().collect::<Vec<_>>() {
        if SENSITIVE_OUTPUT_KEYS.iter().any(|s| key.to_lowercase().contains(s)) {
            outputs.insert(key, Value::String("[REDACTED]".into()));
        }
    }
}
```

### SEC-03: Principle of Least Privilege for Cloud Credentials

**Requirement**: Multi-cloud support (#222) must document minimum required permissions per provider.

| Provider | Operation | Minimum Permissions |
|---|---|---|
| Azure | Investigation | Reader role on target subscription |
| Azure | Deployment | Contributor on resource group (scoped) |
| AWS | Investigation | SecurityAudit managed policy |
| AWS | Deployment | Custom policy with resource-specific permissions |
| GCP | Investigation | Security Reviewer role |
| GCP | Deployment | Editor role on project (scoped) |

**Implementation**: Add `--dry-run` flag to deployment commands that validates permissions without creating resources.

### SEC-04: Defense Against Deserialization Attacks

**Requirement**: All `serde_json::from_str` calls on external input must use size limits.

**Rationale**: SARIF files, Terraform outputs, and cloud API responses are external inputs. A 500MB SARIF file would OOM the process.

**Implementation**:
```rust
const MAX_SARIF_SIZE: usize = 50 * 1024 * 1024; // 50MB

fn parse_sarif_bounded(input: &str) -> Result<SarifLog, DashboardError> {
    if input.len() > MAX_SARIF_SIZE {
        return Err(DashboardError::SarifParse(
            format!("SARIF file exceeds {}MB limit", MAX_SARIF_SIZE / 1024 / 1024)
        ));
    }
    serde_json::from_str(input).map_err(|e| DashboardError::SarifParse(e.to_string()))
}
```

---

## 4. Feature-Specific Security Analysis

### 4.1 Feature #218: MITRE ATT&CK Mapping

**STRIDE Analysis**:

| Threat | Category | Risk | Mitigation |
|---|---|---|---|
| Attacker modifies ATT&CK mapping data to hide techniques | Tampering | Low | Static embedded data, not externally loaded |
| Incorrect ATT&CK mapping causes false sense of coverage | Information Disclosure | Medium | Validate against MITRE published data; test coverage metrics |
| Technique IDs used in downstream integrations (SIEM rules) | Spoofing | Low | Validate technique ID format (SEC-01) |

**Security Requirements**:

- **SEC-ATT-1**: `AttackTechnique.id` must pass `validate_attack_technique_id()` at construction time. Invalid IDs must be rejected, not silently accepted.
- **SEC-ATT-2**: `AttackTechnique.tactics` values must be from a known set (the 14 ATT&CK tactics). Unknown tactics should trigger a warning log but not panic.
- **SEC-ATT-3**: The `enrich_attack_techniques()` function must not modify findings that already have `attack_techniques` populated (agent-provided data takes precedence over static mapping).

### 4.2 Feature #220: Attack Path Graph Visualization

**STRIDE Analysis**:

| Threat | Category | Risk | Mitigation |
|---|---|---|---|
| Graph cycle causes infinite loop in path computation | Denial of Service | High | Visited-set DFS with max depth (existing pattern) |
| Mermaid/DOT output contains unsanitized node labels | Injection | Medium | Escape special chars in rendering output |
| Extremely large graph exhausts memory | Denial of Service | Medium | Cap node/edge count per graph |

**Security Requirements**:

- **SEC-GRAPH-1**: `compute_critical_paths()` must enforce a maximum DFS depth (default: 100) and maximum visited set size (default: 10,000 nodes). Exceeding either limit terminates the search gracefully.
- **SEC-GRAPH-2**: `to_mermaid()` and `to_dot()` must escape node labels and edge labels. Specifically:
  - Mermaid: Escape `"`, `[`, `]`, `(`, `)`, `{`, `}`, `<`, `>`
  - DOT: Escape `"`, `\`, newlines
  - HTML: Standard HTML entity escaping
- **SEC-GRAPH-3**: `build_attack_graph()` must enforce a maximum node count (default: 1,000) and edge count (default: 5,000). Larger inputs should return an error rather than OOM.
- **SEC-GRAPH-4**: The `ExploitabilityScore.score` field must be clamped to `[0.0, 10.0]`. NaN and infinity must be converted to `0.0` at construction time, per the existing NaN-handling convention in `merge.rs`.

```rust
impl ExploitabilityScore {
    pub fn new(score: f64, complexity: AttackComplexity) -> Self {
        let safe_score = if score.is_finite() {
            score.clamp(0.0, 10.0)
        } else {
            0.0
        };
        Self {
            score: safe_score,
            attack_complexity: complexity,
            prerequisites_met: false,
            network_exposed: false,
        }
    }
}
```

### 4.3 Feature #219: Interactive SARIF Dashboard

**This feature has the highest security surface area** — it introduces an HTTP server and processes untrusted external input (SARIF files).

**STRIDE Analysis**:

| Threat | Category | Risk | Mitigation |
|---|---|---|---|
| Dashboard bound to 0.0.0.0 exposes findings on network | Information Disclosure | **Critical** | Hard-code `127.0.0.1` bind address |
| SQL injection via SARIF field values | Tampering | High | Parameterized queries only |
| XSS via finding titles/descriptions in dashboard UI | Spoofing | High | HTML entity escaping on all rendered fields |
| SARIF bomb (huge file) causes OOM | Denial of Service | Medium | File size limit (SEC-04) |
| Path traversal via SARIF file path in import | Tampering | Medium | Validate import path is under data_dir |
| SSRF via SARIF `artifactLocation.uri` | Spoofing | Low | Dashboard never fetches remote URIs |

**Security Requirements**:

- **SEC-DASH-1** (Critical): The dashboard HTTP server MUST bind to `127.0.0.1` only. The `--bind` flag, if added, MUST reject addresses other than `127.0.0.1` and `::1`. This is the single most important security requirement in the v2 design.

```rust
// In dashboard_cmd.rs
fn validate_bind_address(addr: &str) -> Result<SocketAddr, String> {
    let parsed: SocketAddr = addr.parse()
        .map_err(|e| format!("invalid address: {e}"))?;
    match parsed.ip() {
        IpAddr::V4(ip) if ip == Ipv4Addr::LOCALHOST => Ok(parsed),
        IpAddr::V6(ip) if ip == Ipv6Addr::LOCALHOST => Ok(parsed),
        _ => Err("dashboard must bind to localhost only (127.0.0.1 or ::1)".into()),
    }
}
```

- **SEC-DASH-2** (High): All SQLite queries in `dashboard_store.rs` MUST use parameterized queries. No string interpolation/concatenation for SQL. The existing `pf-catalog` uses filesystem storage, so there's no prior parameterized-query pattern to follow — this must be established correctly.

```rust
// CORRECT:
conn.execute(
    "INSERT INTO findings (id, run_id, cwe_id, title, severity) VALUES (?1, ?2, ?3, ?4, ?5)",
    params![id, run_id, cwe_id, title, severity],
)?;

// WRONG - never do this:
conn.execute(&format!("INSERT INTO findings VALUES ('{id}', '{title}')"), [])?;
```

- **SEC-DASH-3** (High): All user-supplied values rendered in the dashboard HTML must be HTML-entity-escaped. Since the design uses vanilla JS or htmx, use `textContent` (not `innerHTML`) for dynamic content, or apply server-side escaping.

```rust
fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
     .replace('<', "&lt;")
     .replace('>', "&gt;")
     .replace('"', "&quot;")
     .replace('\'', "&#x27;")
}
```

- **SEC-DASH-4**: SARIF import must validate file size (≤50MB), valid JSON, and expected SARIF schema structure before inserting into the database. Reject files that don't have `runs[0].results`.

- **SEC-DASH-5**: The dashboard must set security headers on all HTTP responses:

```rust
// Middleware for axum router
async fn security_headers(req: Request, next: Next) -> Response {
    let mut response = next.run(req).await;
    let headers = response.headers_mut();
    headers.insert("X-Content-Type-Options", "nosniff".parse().unwrap());
    headers.insert("X-Frame-Options", "DENY".parse().unwrap());
    headers.insert("Content-Security-Policy", "default-src 'self'".parse().unwrap());
    headers.insert("X-XSS-Protection", "0".parse().unwrap()); // CSP supersedes
    response
}
```

- **SEC-DASH-6**: The `POST /api/runs/import` endpoint must validate Content-Type and reject non-JSON payloads. Request body size must be limited (50MB).

- **SEC-DASH-7**: Dashboard database file permissions should be `0600` (owner read/write only) since it contains security findings that may reference sensitive resource paths.

### 4.4 Feature #221: Compliance Framework Mapping

**STRIDE Analysis**:

| Threat | Category | Risk | Mitigation |
|---|---|---|---|
| Incorrect compliance mapping gives false audit assurance | Repudiation | High | Version-stamp framework mappings; document data sources |
| Compliance report used as evidence in audit | Information Disclosure | Medium | Clearly label as "informational mapping, not audit evidence" |

**Security Requirements**:

- **SEC-COMP-1**: Every compliance mapping function must return a version identifier for the framework data (e.g., `CIS Azure 2.0`, `NIST 800-53 Rev 5`). The compliance report output must include this version.

```rust
pub struct ComplianceControl {
    pub framework: ComplianceFramework,
    pub control_id: String,
    pub title: String,
    pub family: Option<String>,
    /// Framework version, e.g., "rev5" for NIST 800-53.
    pub framework_version: String,
}
```

- **SEC-COMP-2**: Compliance report output must include a disclaimer: "This mapping is informational. It does not constitute compliance certification or audit evidence."

- **SEC-COMP-3**: CIS Benchmark content is licensed. Only map to control IDs and generic titles (publicly available). Do not embed CIS Benchmark descriptions or remediation text verbatim.

### 4.5 Feature #222: Multi-Cloud Support

**STRIDE Analysis**:

| Threat | Category | Risk | Mitigation |
|---|---|---|---|
| AWS/GCP credentials leaked in Terraform state | Information Disclosure | **Critical** | Redact sensitive outputs; use remote state with encryption |
| Wrong provider credentials used for deployment | Spoofing | High | Validate provider matches template before apply |
| Cross-cloud Terraform templates have security flaws | Elevation of Privilege | High | Provider-specific security review for templates |
| AWS IAM/GCP IAM misconfig templates too permissive | Elevation of Privilege | Medium | Least-privilege templates; review by cloud security team |

**Security Requirements**:

- **SEC-CLOUD-1** (Critical): Terraform state files (`terraform.tfstate`) contain secrets. The deployer must:
  - Use `-state` flag to write state to a controlled location
  - Set file permissions to `0600`
  - Warn users if state files are in version-controlled directories
  - Redact sensitive values when displaying terraform output (SEC-02)

- **SEC-CLOUD-2** (High): Each cloud provider's Terraform templates must be reviewed for least-privilege:
  - AWS IAM policies: No `*` resource ARNs; scope to specific resource types
  - GCP IAM bindings: No `roles/owner` or `roles/editor` on project; use custom roles
  - Azure: Existing patterns are acceptable (already scoped to resource groups)

- **SEC-CLOUD-3**: The `CloudResourceType` and provider enums must not accept arbitrary strings. All variants are enum-defined. Deserialization of unknown variants must fail explicitly (serde default behavior for non-`#[serde(other)]` enums).

- **SEC-CLOUD-4**: AWS credential handling must follow the standard credential chain (environment → config file → IMDS). Never store or cache AWS credentials in Powderfinger's own storage. Same for GCP.

- **SEC-CLOUD-5**: Multi-cloud investigation must validate that the user has provided credentials for the target provider before starting a scan. Failing silently with zero findings (because auth failed) would mask real vulnerabilities.

```rust
// In pf-investigate or pf-cli
fn validate_cloud_auth(provider: &CloudProvider) -> Result<(), InvestigationError> {
    match provider {
        CloudProvider::Azure => { /* existing az account show check */ }
        CloudProvider::Aws => {
            // aws sts get-caller-identity
            let output = Command::new("aws")
                .args(["sts", "get-caller-identity"])
                .output()?;
            if !output.status.success() {
                return Err(InvestigationError::AuthFailed(
                    "AWS credentials not configured. Run 'aws configure' or set AWS_ACCESS_KEY_ID".into()
                ));
            }
        }
        CloudProvider::Gcp => {
            // gcloud auth print-access-token
            let output = Command::new("gcloud")
                .args(["auth", "print-access-token"])
                .output()?;
            if !output.status.success() {
                return Err(InvestigationError::AuthFailed(
                    "GCP credentials not configured. Run 'gcloud auth login'".into()
                ));
            }
        }
    }
    Ok(())
}
```

- **SEC-CLOUD-6**: The HCL escaping functions in `pf-terraform/src/hcl.rs` (`escape_hcl_string`, `sanitize_hcl_label`, `sanitize_hcl_reference`) must be applied consistently to all AWS and GCP template generation, not just Azure. Add integration tests that exercise each escaping function with adversarial inputs (e.g., `"; rm -rf /; #` as a resource name).

---

## 5. Existing Security Debt (Pre-v2)

These issues exist in the current codebase and should be addressed before or alongside v2 work:

| Issue | Location | Severity | Recommendation |
|---|---|---|---|
| Terraform output not redacted | `pf-deployer/src/terraform_cli.rs:66-97` | High | Add redaction filter for sensitive keys |
| Bearer token cached in memory without timeout | `pf-shift-left/src/auth.rs:1-94` | Medium | Add TTL-based cache expiry (tokens expire after 1h) |
| No file size limit on scan inputs | `pf-investigate/src/scanner.rs` | Medium | Add configurable max input size |
| Evidence strings concatenated without length limit | `pf-workflow/src/merge.rs:143-176` | Low | Cap evidence string length to prevent oversized findings |

---

## 6. Security Testing Requirements

### 6.1 Required Test Categories

| Category | Features | Test Count (min) |
|---|---|---|
| Input validation | All | 15 |
| SQL injection resistance | #219 | 5 |
| XSS prevention | #219 | 5 |
| Bind address enforcement | #219 | 3 |
| Graph cycle/DoS resistance | #220 | 5 |
| Credential redaction | #222 | 5 |
| HCL injection prevention | #222 | 5 |
| Serialization roundtrip | All | 10 |

### 6.2 Specific Test Scenarios

```rust
// SEC-DASH-1: Bind address enforcement
#[test]
fn dashboard_rejects_non_localhost_bind() {
    assert!(validate_bind_address("0.0.0.0:8080").is_err());
    assert!(validate_bind_address("192.168.1.1:8080").is_err());
    assert!(validate_bind_address("127.0.0.1:8080").is_ok());
    assert!(validate_bind_address("[::1]:8080").is_ok());
}

// SEC-DASH-2: SQL injection via SARIF import
#[test]
fn dashboard_import_handles_sql_injection_in_title() {
    let store = DashboardStore::open(":memory:").unwrap();
    let sarif = sarif_with_title("'; DROP TABLE findings; --");
    let result = store.import_sarif(&sarif, "test");
    assert!(result.is_ok()); // Must succeed (parameterized query handles it)
    let findings = store.query_findings(&FindingFilter::default()).unwrap();
    assert_eq!(findings[0].title, "'; DROP TABLE findings; --");
}

// SEC-GRAPH-2: Mermaid injection
#[test]
fn mermaid_escapes_special_characters() {
    let mut graph = AttackGraph::new("test");
    graph.add_node(AttackNode {
        id: "n1".into(),
        label: "Malicious\"] --> X[\"pwned".into(),
        ..Default::default()
    });
    let mermaid = graph.to_mermaid();
    assert!(!mermaid.contains("pwned"));
}

// SEC-CLOUD-5: Auth validation before scan
#[test]
fn investigation_fails_fast_without_aws_credentials() {
    // Set empty AWS env to force auth failure
    std::env::remove_var("AWS_ACCESS_KEY_ID");
    let result = validate_cloud_auth(&CloudProvider::Aws);
    assert!(result.is_err());
    assert!(result.unwrap_err().to_string().contains("credentials"));
}

// SEC-ATT-1: Technique ID validation
#[test]
fn attack_technique_rejects_invalid_ids() {
    assert!(!validate_attack_technique_id("INVALID"));
    assert!(!validate_attack_technique_id("T1234567"));
    assert!(!validate_attack_technique_id("T1078.0045"));
    assert!(validate_attack_technique_id("T1078"));
    assert!(validate_attack_technique_id("T1078.004"));
}
```

---

## 7. Security Review Checklist

Before merging each feature, the following must be verified:

### Feature #218 (ATT&CK Mapping)
- [ ] Technique IDs validated at construction
- [ ] Tactic values from known set
- [ ] Enrichment doesn't overwrite agent-provided data
- [ ] Serialization backward-compatible

### Feature #219 (Dashboard) — **Highest priority**
- [ ] Bind address locked to localhost
- [ ] All SQL queries parameterized (zero string concatenation)
- [ ] HTML output uses textContent or server-side escaping
- [ ] SARIF import validates size and schema
- [ ] Security headers on all responses
- [ ] Request body size limited
- [ ] Database file permissions set to 0600
- [ ] No CDN/external resource loads (CSP: `default-src 'self'`)

### Feature #220 (Attack Graph)
- [ ] DFS depth limit enforced
- [ ] Node/edge count caps
- [ ] Mermaid/DOT labels escaped
- [ ] NaN/infinity → 0.0 for scores
- [ ] Graph validation checks referential integrity

### Feature #221 (Compliance Mapping)
- [ ] Framework version stamped on all controls
- [ ] Disclaimer in report output
- [ ] No CIS copyrighted content embedded
- [ ] Unknown CWEs return empty (not error)

### Feature #222 (Multi-Cloud)
- [ ] Terraform state file permissions 0600
- [ ] Sensitive output values redacted
- [ ] Least-privilege IAM in all templates
- [ ] Cloud auth validated before scan starts
- [ ] HCL escaping applied to AWS/GCP generators
- [ ] Unknown CloudResourceType variants fail deserialization

---

## 8. Implementation Priority

Security requirements sorted by risk (implement first):

1. **SEC-DASH-1**: Localhost-only bind — blocks network exposure of findings
2. **SEC-CLOUD-1**: Terraform state protection — blocks credential leakage
3. **SEC-DASH-2**: Parameterized SQL — blocks injection in new code
4. **SEC-DASH-3**: XSS prevention — blocks reflected/stored XSS
5. **SEC-02**: Terraform output redaction — fixes existing debt
6. **SEC-CLOUD-5**: Auth validation — prevents silent scan failures
7. **SEC-GRAPH-1**: DFS limits — prevents DoS from cyclic graphs
8. **SEC-04**: Deserialization size limits — prevents OOM from large inputs
9. **SEC-GRAPH-2**: Label escaping — prevents Mermaid/DOT injection
10. **SEC-ATT-1**: Technique ID validation — data integrity

---

## 9. Open Questions for Security Review

1. **Dashboard authentication**: Should the local dashboard require a bearer token even on localhost? (Recommended: optional `--token` flag for shared-machine environments.)
2. **Terraform state encryption**: Should Powderfinger configure AES-encrypted local state by default? (Terraform supports this natively.)
3. **SARIF provenance**: Should imported SARIF files be signed/checksummed to detect tampering? (Recommended: out of scope for v2; document as future work.)
4. **Rate limiting**: Should the dashboard API have rate limiting? (Recommended: no, localhost-only tool.)
