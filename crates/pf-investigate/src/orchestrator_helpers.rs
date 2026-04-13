//! Helper functions for the investigation orchestrator.

use pf_agent::card::AgentCard;
use pf_agent::context::{AzureResource, Finding};
use pf_agent::result::{AgentFinding, AgentResult, AgentStatus};
use pf_types::weakness::Severity;
use pf_workflow::{WorkflowDef, WorkflowPattern};
use std::collections::HashMap;
use std::time::Duration;

const AZ_TIMEOUT: Duration = Duration::from_secs(120);

/// List all accessible subscription IDs via `az account list`.
///
/// Returns an empty vec when az CLI is unavailable or fails.
pub async fn enumerate_all_subscriptions(config_dir: Option<&str>) -> Vec<String> {
    let mut cmd = tokio::process::Command::new("az");
    cmd.args(["account", "list", "--output", "json", "--query", "[].id"]);
    if let Some(dir) = config_dir {
        cmd.env("AZURE_CONFIG_DIR", dir);
    }
    let output = match tokio::time::timeout(AZ_TIMEOUT, cmd.output()).await {
        Ok(Ok(o)) if o.status.success() => o,
        Ok(Ok(o)) => {
            tracing::warn!(
                "az account list failed: {}",
                String::from_utf8_lossy(&o.stderr).trim()
            );
            return Vec::new();
        }
        Ok(Err(e)) => {
            tracing::warn!("az account list exec error: {e}");
            return Vec::new();
        }
        Err(_) => {
            tracing::warn!("az account list timed out");
            return Vec::new();
        }
    };
    let stdout = String::from_utf8_lossy(&output.stdout);
    match serde_json::from_str::<Vec<String>>(&stdout) {
        Ok(subs) => subs,
        Err(e) => {
            tracing::warn!("az account list returned invalid JSON: {e}");
            Vec::new()
        }
    }
}
/// Enumerate resources across multiple subscriptions, merging results.
pub(crate) async fn enumerate_across_subscriptions(
    az_config: Option<&str>,
    subscriptions: &[String],
) -> Vec<AzureResource> {
    if subscriptions.is_empty() {
        return match enumerate_azure_resources(az_config, None).await {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!(error = %e, "Azure enumeration failed, falling back to samples");
                sample_resources()
            }
        };
    }

    let mut all = Vec::new();
    for sub in subscriptions {
        match enumerate_azure_resources(az_config, Some(sub)).await {
            Ok(r) => {
                tracing::info!(subscription = %sub, count = r.len(), "Enumerated resources");
                all.extend(r);
            }
            Err(e) => {
                tracing::warn!(subscription = %sub, error = %e, "Subscription enumeration failed");
            }
        }
    }
    if all.is_empty() {
        tracing::warn!("No resources found across subscriptions, falling back to samples");
        sample_resources()
    } else {
        all
    }
}

/// Check if az CLI is available and authenticated.
pub(crate) async fn check_az_auth(config_dir: Option<&str>) -> bool {
    let mut cmd = tokio::process::Command::new("az");
    cmd.args(["account", "show", "--output", "json"]);
    if let Some(dir) = config_dir {
        cmd.env("AZURE_CONFIG_DIR", dir);
    }
    match tokio::time::timeout(AZ_TIMEOUT, cmd.output()).await {
        Ok(Ok(output)) => output.status.success(),
        _ => false,
    }
}
/// Enumerate resources from Azure using `az resource list`.
async fn enumerate_azure_resources(
    config_dir: Option<&str>,
    subscription: Option<&str>,
) -> Result<Vec<AzureResource>, String> {
    let mut cmd = tokio::process::Command::new("az");
    cmd.args(["resource", "list", "--output", "json"]);
    if let Some(sub) = subscription {
        cmd.args(["--subscription", sub]);
    }
    if let Some(dir) = config_dir {
        cmd.env("AZURE_CONFIG_DIR", dir);
    }

    let output = tokio::time::timeout(AZ_TIMEOUT, cmd.output())
        .await
        .map_err(|_| format!("az resource list timed out after {}s", AZ_TIMEOUT.as_secs()))?
        .map_err(|e| format!("Failed to run az CLI: {e}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("az resource list failed: {stderr}"));
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let raw: Vec<serde_json::Value> =
        serde_json::from_str(&stdout).map_err(|e| format!("Failed to parse az output: {e}"))?;
    Ok(raw
        .iter()
        .filter_map(|v| {
            Some(AzureResource {
                resource_id: v.get("id")?.as_str()?.to_string(),
                resource_type: v.get("type")?.as_str()?.to_string(),
                name: v.get("name")?.as_str()?.to_string(),
                resource_group: v
                    .get("resourceGroup")
                    .and_then(|r| r.as_str())
                    .unwrap_or("unknown")
                    .to_string(),
                location: v
                    .get("location")
                    .and_then(|l| l.as_str())
                    .unwrap_or("unknown")
                    .to_string(),
                properties: HashMap::new(),
            })
        })
        .collect())
}

pub(crate) fn count_severity(findings: &[Finding], sev: Severity) -> usize {
    findings.iter().filter(|f| f.severity == sev).count()
}

/// Select specialist agents for deep-dive based on finding targets.
pub(crate) fn select_specialists(
    cards: &[AgentCard],
    targets: &[crate::phases::DeepDiveTarget],
) -> Vec<String> {
    let mut specialists = Vec::new();
    let cwes: Vec<&str> = targets.iter().map(|t| t.cwe_id.as_str()).collect();

    if cwes.iter().any(|c| {
        matches!(
            *c,
            "CWE-311" | "CWE-312" | "CWE-319" | "CWE-326" | "CWE-327" | "CWE-522" | "CWE-798"
        )
    }) {
        specialists.push("secrets-auditor");
    }
    if cwes.iter().any(|c| {
        matches!(
            *c,
            "CWE-284"
                | "CWE-285"
                | "CWE-269"
                | "CWE-276"
                | "CWE-287"
                | "CWE-306"
                | "CWE-862"
                | "CWE-863"
        )
    }) {
        specialists.push("iam-path-analyst");
    }
    if cwes.iter().any(|c| *c == "CWE-693" || *c == "CWE-400") {
        specialists.push("network-exposure-mapper");
    }
    specialists.push("attack-path-synthesizer");

    let available: Vec<String> = specialists
        .into_iter()
        .filter(|name| cards.iter().any(|c| c.name == *name))
        .map(String::from)
        .collect();
    if available.is_empty() {
        cards.iter().take(3).map(|c| c.name.clone()).collect()
    } else {
        available
    }
}

/// Select debate agents for cross-validation (pro, con, synthesizer).
///
/// # Panics
/// Panics if `cards` has fewer than 3 elements.
pub(crate) fn select_debate_agents(cards: &[AgentCard]) -> [String; 3] {
    assert!(
        cards.len() >= 3,
        "select_debate_agents requires ≥3 agent cards, got {}",
        cards.len()
    );
    let find = |name: &str, fallback: usize| -> String {
        cards
            .iter()
            .find(|c| c.name == name)
            .map(|c| c.name.clone())
            .unwrap_or_else(|| cards[fallback].name.clone())
    };
    [
        find("finding-triage", 0),
        find("red-team-agent", 1),
        find("verdict-synthesizer", 2),
    ]
}

/// Build a workflow definition from loaded agent cards (used for Tier 2).
pub(crate) fn build_workflow_def(cards: &[AgentCard], pattern: &WorkflowPattern) -> WorkflowDef {
    let names: Vec<&str> = cards.iter().map(|c| c.name.as_str()).collect();
    match pattern {
        WorkflowPattern::Debate if cards.len() >= 3 => WorkflowDef::debate(
            "investigation",
            &cards[0].name,
            &cards[1].name,
            &cards[2].name,
        ),
        WorkflowPattern::Swarm => WorkflowDef::swarm("investigation", names),
        _ => WorkflowDef::pipeline("investigation", names),
    }
}

/// Convert context [`Finding`]s into an [`AgentResult`] for the workflow result.
pub(crate) fn findings_to_agent_result(agent_name: &str, findings: &[Finding]) -> AgentResult {
    let agent_findings: Vec<AgentFinding> = findings
        .iter()
        .map(|f| AgentFinding {
            cwe_id: f.cwe_id.clone(),
            title: f.title.clone(),
            description: f.description.clone(),
            severity: f.severity.clone(),
            resource_id: f.resource_id.clone(),
            resource_type: f.resource_type.clone(),
            evidence: f.evidence.clone(),
            remediation: f.remediation.clone(),
            confidence: f.confidence,
        })
        .collect();

    let avg_conf = if agent_findings.is_empty() {
        0.0
    } else {
        let avg =
            agent_findings.iter().map(|f| f.confidence).sum::<f64>() / agent_findings.len() as f64;
        if avg.is_finite() { avg } else { 0.0 }
    };

    AgentResult {
        findings: agent_findings,
        confidence: avg_conf,
        status: AgentStatus::Success,
        ..AgentResult::empty(agent_name, "static")
    }
}

/// Sample Azure resources for demo/testing when az CLI is unavailable.
///
/// Returns six resources with properties that trigger common scanner rules.
pub(crate) fn sample_resources() -> Vec<AzureResource> {
    vec![
        azure_resource(
            "demostorage",
            "Microsoft.Storage/storageAccounts",
            HashMap::from([
                ("allowBlobPublicAccess".into(), serde_json::json!(true)),
                ("supportsHttpsTrafficOnly".into(), serde_json::json!(false)),
            ]),
        ),
        azure_resource(
            "demosql",
            "Microsoft.Sql/servers",
            HashMap::from([
                ("minimalTlsVersion".into(), serde_json::json!("1.0")),
                ("publicNetworkAccess".into(), serde_json::json!("Enabled")),
            ]),
        ),
        azure_resource(
            "demowebapp",
            "Microsoft.Web/sites",
            HashMap::from([
                ("httpsOnly".into(), serde_json::json!(false)),
                ("clientCertEnabled".into(), serde_json::json!(false)),
            ]),
        ),
        azure_resource(
            "demokv",
            "Microsoft.KeyVault/vaults",
            HashMap::from([
                ("enableSoftDelete".into(), serde_json::json!(false)),
                ("enablePurgeProtection".into(), serde_json::json!(false)),
            ]),
        ),
        azure_resource(
            "demonsg",
            "Microsoft.Network/networkSecurityGroups",
            HashMap::from([(
                "securityRules".into(),
                serde_json::json!([{
                    "name": "AllowAll",
                    "properties": {
                        "sourceAddressPrefix": "*",
                        "destinationPortRange": "*",
                        "access": "Allow",
                        "direction": "Inbound"
                    }
                }]),
            )]),
        ),
        azure_resource(
            "demoaks",
            "Microsoft.ContainerService/managedClusters",
            HashMap::from([
                ("enableRBAC".into(), serde_json::json!(false)),
                (
                    "networkProfile".into(),
                    serde_json::json!({"networkPolicy": "none"}),
                ),
            ]),
        ),
    ]
}

/// Shorthand builder for sample resources.
pub(crate) fn azure_resource(
    name: &str,
    rtype: &str,
    properties: HashMap<String, serde_json::Value>,
) -> AzureResource {
    AzureResource {
        resource_id: format!(
            "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/demo-rg/providers/{rtype}/{name}"
        ),
        resource_type: rtype.into(),
        name: name.into(),
        resource_group: "demo-rg".into(),
        location: "eastus".into(),
        properties,
    }
}

/// Best-effort snapshot persistence (non-fatal on failure).
pub(crate) fn save_snapshot(
    config: &crate::InvestigationConfig,
    summary: &crate::InvestigationSummary,
    findings: &[Finding],
    total_tokens: u64,
    agent_count: usize,
) {
    let snap =
        crate::persistence::build_snapshot(config, summary, findings, agent_count, total_tokens);
    let path = std::path::PathBuf::from("outputs/investigations");
    if let Ok(store) = crate::persistence::InvestigationStore::new(&path) {
        match store.save(&snap) {
            Ok(p) => tracing::info!(path = %p.display(), "Snapshot saved"),
            Err(e) => tracing::warn!(error = %e, "Failed to save snapshot"),
        }
    }
}

/// Publish agent results to the message bus (findings + completion).
pub(crate) fn publish_agent_results(
    bus: &Option<pf_workflow::bus::MessageBus>,
    results: &[AgentResult],
    phase: &str,
) {
    let Some(b) = bus else { return };
    for ar in results {
        for f in &ar.findings {
            let finding = Finding {
                id: format!("{}-{}", ar.agent_name, f.cwe_id),
                cwe_id: f.cwe_id.clone(),
                title: f.title.clone(),
                description: f.description.clone(),
                severity: f.severity.clone(),
                resource_id: f.resource_id.clone(),
                resource_type: f.resource_type.clone(),
                evidence: f.evidence.clone(),
                remediation: f.remediation.clone(),
                confidence: f.confidence,
                agent_name: ar.agent_name.clone(),
            };
            b.publish_finding(&ar.agent_name, phase, finding);
        }
        b.publish_complete(&ar.agent_name, phase, ar.findings.len(), ar.duration_ms);
    }
}
