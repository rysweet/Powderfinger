use std::collections::HashMap;

use chrono::Duration;
use pf_types::Severity;

use crate::rules::DetectionRule;
use crate::types::{ActivityLogEntry, Finding, LogEntry};

fn activity_entries(logs: &[LogEntry]) -> Vec<&ActivityLogEntry> {
    logs.iter()
        .filter_map(|e| match e {
            LogEntry::Activity(a) => Some(a),
            _ => None,
        })
        .collect()
}

// ── RT-RES-001: Key Vault Secret Enumeration ────────────────────────

pub struct KvSecretEnumeration {
    pub threshold: usize,
    pub window_minutes: i64,
}
impl Default for KvSecretEnumeration {
    fn default() -> Self {
        Self {
            threshold: 10,
            window_minutes: 5,
        }
    }
}

impl DetectionRule for KvSecretEnumeration {
    fn id(&self) -> &str {
        "RT-RES-001"
    }
    fn title(&self) -> &str {
        "Key Vault secret enumeration"
    }
    fn description(&self) -> &str {
        "Rapid listing/reading of multiple Key Vault secrets"
    }
    fn severity(&self) -> Severity {
        Severity::High
    }
    fn mitre_techniques(&self) -> Vec<String> {
        vec!["T1555".into()]
    }

    fn evaluate(&self, logs: &[LogEntry]) -> Vec<Finding> {
        let ops: Vec<_> = activity_entries(logs)
            .into_iter()
            .filter(|a| {
                a.operation_name
                    .contains("Microsoft.KeyVault/vaults/secrets")
                    && (a.operation_name.contains("read") || a.operation_name.contains("list"))
                    && a.status == "Succeeded"
            })
            .collect();

        let mut by_caller: HashMap<&str, Vec<&ActivityLogEntry>> = HashMap::new();
        for op in &ops {
            by_caller.entry(op.caller.as_str()).or_default().push(op);
        }

        let window = Duration::minutes(self.window_minutes);
        let mut findings = Vec::new();
        for (caller, mut entries) in by_caller {
            entries.sort_by_key(|e| e.timestamp);
            if entries.len() >= self.threshold {
                let span = entries.last().unwrap().timestamp - entries.first().unwrap().timestamp;
                if span <= window {
                    findings.push(
                        Finding::new(self.id(), self.title(), self.severity())
                            .with_description(format!(
                                "{} accessed {} KV secrets in {}min",
                                caller,
                                entries.len(),
                                span.num_minutes()
                            ))
                            .with_mitre(self.mitre_techniques())
                            .with_principal(caller),
                    );
                }
            }
        }
        findings
    }
}

// ── RT-RES-002: Key Vault Access Policy Change ──────────────────────

pub struct KvAccessPolicyChange;

impl DetectionRule for KvAccessPolicyChange {
    fn id(&self) -> &str {
        "RT-RES-002"
    }
    fn title(&self) -> &str {
        "Key Vault access policy modified"
    }
    fn description(&self) -> &str {
        "Access policy on a Key Vault was added or changed"
    }
    fn severity(&self) -> Severity {
        Severity::Medium
    }
    fn mitre_techniques(&self) -> Vec<String> {
        vec!["T1098".into()]
    }

    fn evaluate(&self, logs: &[LogEntry]) -> Vec<Finding> {
        activity_entries(logs)
            .into_iter()
            .filter(|a| {
                a.operation_name
                    .contains("Microsoft.KeyVault/vaults/accessPolicies")
                    && a.operation_name.contains("write")
                    && a.status == "Succeeded"
            })
            .map(|a| {
                Finding::new(self.id(), self.title(), self.severity())
                    .with_description(format!("{} modified KV access policy", a.caller))
                    .with_mitre(self.mitre_techniques())
                    .with_principal(&a.caller)
                    .with_resource(&a.resource_id)
            })
            .collect()
    }
}

// ── RT-RES-003: Key Vault Purge Protection Disabled ─────────────────

pub struct KvPurgeProtectionDisable;

impl DetectionRule for KvPurgeProtectionDisable {
    fn id(&self) -> &str {
        "RT-RES-003"
    }
    fn title(&self) -> &str {
        "Key Vault purge protection disabled"
    }
    fn description(&self) -> &str {
        "Purge protection removed, allowing permanent secret deletion"
    }
    fn severity(&self) -> Severity {
        Severity::Critical
    }
    fn mitre_techniques(&self) -> Vec<String> {
        vec!["T1485".into()]
    }

    fn evaluate(&self, logs: &[LogEntry]) -> Vec<Finding> {
        activity_entries(logs)
            .into_iter()
            .filter(|a| {
                a.operation_name.contains("Microsoft.KeyVault/vaults/write")
                    && a.status == "Succeeded"
                    && a.properties
                        .get("enablePurgeProtection")
                        .and_then(|v| v.as_bool())
                        .is_some_and(|v| !v)
            })
            .map(|a| {
                Finding::new(self.id(), self.title(), self.severity())
                    .with_description(format!("{} disabled KV purge protection", a.caller))
                    .with_mitre(self.mitre_techniques())
                    .with_principal(&a.caller)
                    .with_resource(&a.resource_id)
            })
            .collect()
    }
}

// ── RT-RES-004: Storage Account Public Access Enabled ───────────────

pub struct StoragePublicAccess;

impl DetectionRule for StoragePublicAccess {
    fn id(&self) -> &str {
        "RT-RES-004"
    }
    fn title(&self) -> &str {
        "Storage account public access enabled"
    }
    fn description(&self) -> &str {
        "Blob public access was enabled on a storage account"
    }
    fn severity(&self) -> Severity {
        Severity::High
    }
    fn mitre_techniques(&self) -> Vec<String> {
        vec!["T1530".into()]
    }

    fn evaluate(&self, logs: &[LogEntry]) -> Vec<Finding> {
        activity_entries(logs)
            .into_iter()
            .filter(|a| {
                a.operation_name
                    .contains("Microsoft.Storage/storageAccounts/write")
                    && a.status == "Succeeded"
                    && a.properties
                        .get("allowBlobPublicAccess")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false)
            })
            .map(|a| {
                Finding::new(self.id(), self.title(), self.severity())
                    .with_description(format!("{} enabled public blob access", a.caller))
                    .with_mitre(self.mitre_techniques())
                    .with_principal(&a.caller)
                    .with_resource(&a.resource_id)
            })
            .collect()
    }
}

// ── RT-RES-005: SAS Token Creation Burst ────────────────────────────

pub struct SasTokenBurst {
    pub threshold: usize,
    pub window_minutes: i64,
}
impl Default for SasTokenBurst {
    fn default() -> Self {
        Self {
            threshold: 10,
            window_minutes: 5,
        }
    }
}

impl DetectionRule for SasTokenBurst {
    fn id(&self) -> &str {
        "RT-RES-005"
    }
    fn title(&self) -> &str {
        "SAS token creation burst"
    }
    fn description(&self) -> &str {
        "Rapid creation of many shared access signatures"
    }
    fn severity(&self) -> Severity {
        Severity::Medium
    }
    fn mitre_techniques(&self) -> Vec<String> {
        vec!["T1528".into()]
    }

    fn evaluate(&self, logs: &[LogEntry]) -> Vec<Finding> {
        let ops: Vec<_> = activity_entries(logs)
            .into_iter()
            .filter(|a| {
                a.operation_name.contains("listServiceSas")
                    || a.operation_name.contains("listAccountSas")
            })
            .collect();

        if ops.len() < self.threshold {
            return Vec::new();
        }

        let mut sorted: Vec<_> = ops;
        sorted.sort_by_key(|e| e.timestamp);
        let window = Duration::minutes(self.window_minutes);

        let mut findings = Vec::new();
        for i in 0..sorted.len() {
            let count = sorted[i..]
                .iter()
                .take_while(|e| e.timestamp - sorted[i].timestamp <= window)
                .count();
            if count >= self.threshold {
                findings.push(
                    Finding::new(self.id(), self.title(), self.severity())
                        .with_description(format!(
                            "{count} SAS tokens created in {}min",
                            self.window_minutes
                        ))
                        .with_mitre(self.mitre_techniques()),
                );
                break;
            }
        }
        findings
    }
}

// ── RT-RES-006: Storage Firewall Disabled ───────────────────────────

pub struct StorageFirewallDisabled;

impl DetectionRule for StorageFirewallDisabled {
    fn id(&self) -> &str {
        "RT-RES-006"
    }
    fn title(&self) -> &str {
        "Storage firewall disabled"
    }
    fn description(&self) -> &str {
        "Storage account network rules set to allow all"
    }
    fn severity(&self) -> Severity {
        Severity::High
    }
    fn mitre_techniques(&self) -> Vec<String> {
        vec!["T1562.007".into()]
    }

    fn evaluate(&self, logs: &[LogEntry]) -> Vec<Finding> {
        activity_entries(logs)
            .into_iter()
            .filter(|a| {
                a.operation_name
                    .contains("Microsoft.Storage/storageAccounts/write")
                    && a.status == "Succeeded"
                    && a.properties
                        .get("networkRuleSet")
                        .and_then(|v| v.get("defaultAction"))
                        .and_then(|v| v.as_str())
                        .is_some_and(|s| s == "Allow")
            })
            .map(|a| {
                Finding::new(self.id(), self.title(), self.severity())
                    .with_description(format!("{} disabled storage firewall", a.caller))
                    .with_mitre(self.mitre_techniques())
                    .with_principal(&a.caller)
                    .with_resource(&a.resource_id)
            })
            .collect()
    }
}

/// Returns all resource detection rules.
pub fn rules() -> Vec<Box<dyn DetectionRule>> {
    vec![
        Box::new(KvSecretEnumeration::default()),
        Box::new(KvAccessPolicyChange),
        Box::new(KvPurgeProtectionDisable),
        Box::new(StoragePublicAccess),
        Box::new(SasTokenBurst::default()),
        Box::new(StorageFirewallDisabled),
    ]
}

#[cfg(test)]
#[path = "resource_tests.rs"]
mod tests;
