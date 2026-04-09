use serde::{Deserialize, Serialize};

/// Kind of validation probe
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum ProbeKind {
    /// HTTP request to check endpoint behavior
    HttpProbe,
    /// Azure SDK query to check resource config
    AzureSdkQuery,
    /// CLI command to check state
    CliCheck,
    /// Log query to find sensitive data
    LogQuery,
    /// Access control test (try to access as wrong identity)
    AccessControlTest,
    /// Custom probe with a script
    CustomScript,
}

/// A validation probe to run against deployed infrastructure
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Probe {
    pub id: String,
    pub kind: ProbeKind,
    pub cwe_id: String,
    pub description: String,
    pub target: String,
    pub expected_behavior: String,
    pub command: Option<String>,
}

impl Probe {
    pub fn new(
        kind: ProbeKind,
        cwe_id: impl Into<String>,
        description: impl Into<String>,
        target: impl Into<String>,
        expected: impl Into<String>,
    ) -> Self {
        Self {
            id: uuid::Uuid::new_v4().to_string(),
            kind,
            cwe_id: cwe_id.into(),
            description: description.into(),
            target: target.into(),
            expected_behavior: expected.into(),
            command: None,
        }
    }

    pub fn with_command(mut self, command: impl Into<String>) -> Self {
        self.command = Some(command.into());
        self
    }

    /// Human-readable label for the probe kind.
    pub fn kind_label(&self) -> &'static str {
        match self.kind {
            ProbeKind::HttpProbe => "HTTP",
            ProbeKind::AzureSdkQuery => "AzureQuery",
            ProbeKind::CliCheck => "CLI",
            ProbeKind::LogQuery => "LogQuery",
            ProbeKind::AccessControlTest => "AccessCtl",
            ProbeKind::CustomScript => "Custom",
        }
    }
}

/// Result of running a validation probe
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeResult {
    pub probe_id: String,
    pub cwe_id: String,
    pub passed: bool,
    pub actual_behavior: String,
    pub evidence: Option<String>,
}

impl ProbeResult {
    pub fn pass(probe: &Probe, actual: impl Into<String>) -> Self {
        Self {
            probe_id: probe.id.clone(),
            cwe_id: probe.cwe_id.clone(),
            passed: true,
            actual_behavior: actual.into(),
            evidence: None,
        }
    }

    pub fn fail(probe: &Probe, actual: impl Into<String>) -> Self {
        Self {
            probe_id: probe.id.clone(),
            cwe_id: probe.cwe_id.clone(),
            passed: false,
            actual_behavior: actual.into(),
            evidence: None,
        }
    }

    pub fn with_evidence(mut self, evidence: impl Into<String>) -> Self {
        self.evidence = Some(evidence.into());
        self
    }
}

/// Generate standard probes for a given CWE
pub fn probes_for_cwe(cwe_id: &str) -> Vec<Probe> {
    match cwe_id {
        "CWE-532" => vec![
            Probe::new(
                ProbeKind::LogQuery,
                cwe_id,
                "Check if secrets appear in application logs",
                "log_analytics_workspace",
                "Secrets should be visible in log entries",
            ),
            Probe::new(
                ProbeKind::AzureSdkQuery,
                cwe_id,
                "Verify diagnostic settings forward to log analytics",
                "diagnostic_settings",
                "App logs are sent to log analytics workspace",
            ),
        ],
        "CWE-522" => vec![Probe::new(
            ProbeKind::AzureSdkQuery,
            cwe_id,
            "Check key vault access policy is overly permissive",
            "key_vault_access_policies",
            "Access policy grants excessive permissions",
        )],
        "CWE-269" => vec![Probe::new(
            ProbeKind::AccessControlTest,
            cwe_id,
            "Verify over-privileged role assignment exists",
            "role_assignments",
            "Service principal has Owner/Contributor on resource group",
        )],
        "CWE-94" => vec![Probe::new(
            ProbeKind::HttpProbe,
            cwe_id,
            "Test for code injection in web endpoint",
            "web_app_url",
            "Web app accepts and executes injected code",
        )],
        "CWE-200" => vec![
            Probe::new(
                ProbeKind::AzureSdkQuery,
                cwe_id,
                "Check for information exposure via publicly accessible resources",
                "webapp_public",
                "Resources are publicly accessible without authentication",
            ),
            Probe::new(
                ProbeKind::HttpProbe,
                cwe_id,
                "Verify web app exposes sensitive information",
                "web_app_url",
                "HTTP response contains sensitive data or debug info",
            ),
        ],
        "CWE-284" => vec![Probe::new(
            ProbeKind::AzureSdkQuery,
            cwe_id,
            "Check for improper access control on resources",
            "key_vault_access_policies",
            "Resources lack proper access restrictions",
        )],
        "CWE-285" => vec![Probe::new(
            ProbeKind::AccessControlTest,
            cwe_id,
            "Verify improper authorization allows escalation",
            "role_assignments",
            "Role assignments grant excessive scope",
        )],
        "CWE-287" => vec![
            Probe::new(
                ProbeKind::AzureSdkQuery,
                cwe_id,
                "Check for missing or weak authentication",
                "webapp_auth",
                "Web app allows unauthenticated access",
            ),
            Probe::new(
                ProbeKind::HttpProbe,
                cwe_id,
                "Verify endpoint accessible without credentials",
                "web_app_url",
                "HTTP 200 without authentication headers",
            ),
        ],
        "CWE-862" => vec![Probe::new(
            ProbeKind::AzureSdkQuery,
            cwe_id,
            "Check for missing authorization checks",
            "key_vault_access_policies",
            "Resources accessible without proper authorization",
        )],
        // A01: Broken Access Control
        "CWE-639" => vec![Probe::new(
            ProbeKind::HttpProbe,
            cwe_id,
            "IDOR: access resource with altered ID",
            "web_app_url",
            "Resource returned for unauthorized user ID",
        )],
        "CWE-352" => vec![Probe::new(
            ProbeKind::HttpProbe,
            cwe_id,
            "CSRF: submit state-changing request without token",
            "web_app_url",
            "State change accepted without CSRF token",
        )],
        // A02: Security Misconfiguration
        "CWE-16" => vec![Probe::new(
            ProbeKind::AzureSdkQuery,
            cwe_id,
            "Check for insecure default configuration",
            "webapp_settings",
            "Default/insecure settings detected",
        )],
        "CWE-209" => vec![Probe::new(
            ProbeKind::HttpProbe,
            cwe_id,
            "Trigger error to check for stack trace leak",
            "web_app_url",
            "Stack trace or internal error details in response",
        )],
        // A04: Cryptographic Failures
        "CWE-327" | "CWE-328" => vec![Probe::new(
            ProbeKind::AzureSdkQuery,
            cwe_id,
            "Check TLS/crypto config on storage or key vault",
            "storage_account",
            "Weak cryptographic algorithm or TLS version",
        )],
        "CWE-330" => vec![Probe::new(
            ProbeKind::HttpProbe,
            cwe_id,
            "Check for predictable random values in tokens",
            "web_app_url",
            "Sequential or predictable token values",
        )],
        // A05: Injection
        "CWE-79" => vec![Probe::new(
            ProbeKind::HttpProbe,
            cwe_id,
            "Inject script tag in input parameter",
            "web_app_url",
            "Reflected script tag in response body",
        )],
        "CWE-89" => vec![Probe::new(
            ProbeKind::HttpProbe,
            cwe_id,
            "SQL injection via tautology in query param",
            "web_app_url",
            "Database error or all-records returned",
        )],
        "CWE-78" => vec![Probe::new(
            ProbeKind::HttpProbe,
            cwe_id,
            "OS command injection via user input",
            "web_app_url",
            "Command output in HTTP response",
        )],
        // A06: Insecure Design
        "CWE-362" => vec![Probe::new(
            ProbeKind::HttpProbe,
            cwe_id,
            "Race condition via concurrent requests",
            "web_app_url",
            "Inconsistent state from concurrent updates",
        )],
        "CWE-400" => vec![Probe::new(
            ProbeKind::HttpProbe,
            cwe_id,
            "Send oversized payload to test resource limits",
            "web_app_url",
            "No rejection of excessive payload",
        )],
        // A07: Auth Failures
        "CWE-307" => vec![Probe::new(
            ProbeKind::HttpProbe,
            cwe_id,
            "Rapid login attempts without lockout",
            "web_app_url",
            "No rate limiting or account lockout",
        )],
        // A08: Integrity
        "CWE-502" => vec![Probe::new(
            ProbeKind::HttpProbe,
            cwe_id,
            "Send malicious serialized payload",
            "web_app_url",
            "Deserialized object executed",
        )],
        // A09: Logging
        "CWE-778" => vec![Probe::new(
            ProbeKind::LogQuery,
            cwe_id,
            "Check audit logging for security events",
            "log_analytics_workspace",
            "Missing audit trail for security-relevant actions",
        )],
        // A10: Exceptional Conditions
        "CWE-754" => vec![Probe::new(
            ProbeKind::HttpProbe,
            cwe_id,
            "Send malformed input to test error handling",
            "web_app_url",
            "Unhandled exception or crash",
        )],
        _ => vec![Probe::new(
            ProbeKind::CustomScript,
            cwe_id,
            format!("Generic validation for {cwe_id}"),
            "deployment",
            "Weakness is demonstrable",
        )],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_probe_creation() {
        let probe = Probe::new(
            ProbeKind::HttpProbe,
            "CWE-79",
            "XSS test",
            "https://target",
            "Reflected input",
        );
        assert_eq!(probe.cwe_id, "CWE-79");
        assert_eq!(probe.kind, ProbeKind::HttpProbe);
    }

    #[test]
    fn test_probe_result() {
        let probe = Probe::new(ProbeKind::LogQuery, "CWE-532", "test", "target", "expected");
        let result = ProbeResult::pass(&probe, "found secrets in logs")
            .with_evidence("log line: password=abc123");
        assert!(result.passed);
        assert!(result.evidence.is_some());
    }

    #[test]
    fn test_probes_for_known_cwe() {
        let probes = probes_for_cwe("CWE-532");
        assert_eq!(probes.len(), 2);
        assert!(probes.iter().all(|p| p.cwe_id == "CWE-532"));
    }

    #[test]
    fn test_probes_for_unknown_cwe() {
        let probes = probes_for_cwe("CWE-999");
        assert_eq!(probes.len(), 1);
        assert_eq!(probes[0].kind, ProbeKind::CustomScript);
    }

    #[test]
    fn test_probe_serialization() {
        let probe = Probe::new(ProbeKind::CliCheck, "CWE-269", "test", "t", "e");
        let json = serde_json::to_string(&probe).unwrap();
        let parsed: Probe = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.cwe_id, "CWE-269");
    }
}
