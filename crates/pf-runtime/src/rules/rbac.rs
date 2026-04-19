use std::collections::HashMap;

use chrono::Duration;
use pf_types::Severity;

use crate::rules::DetectionRule;
use crate::types::{ActivityLogEntry, Finding, LogEntry};

/// Helper: extract activity entries from mixed logs.
fn activity_entries(logs: &[LogEntry]) -> Vec<&ActivityLogEntry> {
    logs.iter()
        .filter_map(|e| match e {
            LogEntry::Activity(a) => Some(a),
            _ => None,
        })
        .collect()
}

fn is_role_assignment(op: &str) -> bool {
    op.contains("Microsoft.Authorization/roleAssignments/write")
}

// ── RT-RBAC-001: Role Assignment Burst ──────────────────────────────

pub struct RoleAssignmentBurst {
    pub threshold: usize,
    pub window_minutes: i64,
}
impl Default for RoleAssignmentBurst {
    fn default() -> Self {
        Self {
            threshold: 5,
            window_minutes: 10,
        }
    }
}

impl DetectionRule for RoleAssignmentBurst {
    fn id(&self) -> &str {
        "RT-RBAC-001"
    }
    fn title(&self) -> &str {
        "Role assignment burst"
    }
    fn description(&self) -> &str {
        "Many role assignments by one caller in short window"
    }
    fn severity(&self) -> Severity {
        Severity::High
    }
    fn mitre_techniques(&self) -> Vec<String> {
        vec!["T1098.001".into()]
    }

    fn evaluate(&self, logs: &[LogEntry]) -> Vec<Finding> {
        let ops: Vec<_> = activity_entries(logs)
            .into_iter()
            .filter(|a| is_role_assignment(&a.operation_name) && a.status == "Succeeded")
            .collect();

        let mut by_caller: HashMap<&str, Vec<&ActivityLogEntry>> = HashMap::new();
        for op in &ops {
            by_caller.entry(op.caller.as_str()).or_default().push(op);
        }

        let window = Duration::minutes(self.window_minutes);
        let mut findings = Vec::new();
        for (caller, mut entries) in by_caller {
            entries.sort_by_key(|e| e.timestamp);
            for i in 0..entries.len() {
                let count = entries[i..]
                    .iter()
                    .take_while(|e| e.timestamp - entries[i].timestamp <= window)
                    .count();
                if count >= self.threshold {
                    findings.push(
                        Finding::new(self.id(), self.title(), self.severity())
                            .with_description(format!(
                                "{} assigned {} roles in {}min",
                                caller, count, self.window_minutes
                            ))
                            .with_mitre(self.mitre_techniques())
                            .with_principal(caller),
                    );
                    break;
                }
            }
        }
        findings
    }
}

// ── RT-RBAC-002: Self-Elevation ─────────────────────────────────────

pub struct SelfElevation;

impl DetectionRule for SelfElevation {
    fn id(&self) -> &str {
        "RT-RBAC-002"
    }
    fn title(&self) -> &str {
        "RBAC self-elevation"
    }
    fn description(&self) -> &str {
        "User assigned a privileged role to themselves"
    }
    fn severity(&self) -> Severity {
        Severity::Critical
    }
    fn mitre_techniques(&self) -> Vec<String> {
        vec!["T1548".into()]
    }

    fn evaluate(&self, logs: &[LogEntry]) -> Vec<Finding> {
        activity_entries(logs)
            .into_iter()
            .filter(|a| {
                is_role_assignment(&a.operation_name)
                    && a.status == "Succeeded"
                    && a.properties
                        .get("principalId")
                        .and_then(|v| v.as_str())
                        .is_some_and(|pid| {
                            a.caller.contains(pid)
                                || a.properties
                                    .get("callerObjectId")
                                    .and_then(|v| v.as_str())
                                    .is_some_and(|cid| cid == pid)
                        })
            })
            .map(|a| {
                Finding::new(self.id(), self.title(), self.severity())
                    .with_description(format!("{} assigned role to self", a.caller))
                    .with_mitre(self.mitre_techniques())
                    .with_principal(&a.caller)
                    .with_evidence(vec![LogEntry::Activity(a.clone())])
            })
            .collect()
    }
}

// ── RT-RBAC-003: Custom Role With Dangerous Permissions ─────────────

pub struct DangerousCustomRole;

const DANGEROUS_ACTIONS: &[&str] = &[
    "*/write",
    "*/delete",
    "*/action",
    "Microsoft.Authorization/*",
    "Microsoft.KeyVault/vaults/secrets/*",
];

impl DetectionRule for DangerousCustomRole {
    fn id(&self) -> &str {
        "RT-RBAC-003"
    }
    fn title(&self) -> &str {
        "Custom role with dangerous permissions"
    }
    fn description(&self) -> &str {
        "Custom role definition includes wildcard or privileged actions"
    }
    fn severity(&self) -> Severity {
        Severity::High
    }
    fn mitre_techniques(&self) -> Vec<String> {
        vec!["T1098".into()]
    }

    fn evaluate(&self, logs: &[LogEntry]) -> Vec<Finding> {
        activity_entries(logs)
            .into_iter()
            .filter(|a| {
                a.operation_name
                    .contains("Microsoft.Authorization/roleDefinitions/write")
                    && a.status == "Succeeded"
            })
            .filter(|a| {
                let props = a.properties.to_string();
                DANGEROUS_ACTIONS.iter().any(|d| props.contains(d))
            })
            .map(|a| {
                Finding::new(self.id(), self.title(), self.severity())
                    .with_description(format!("{} created dangerous custom role", a.caller))
                    .with_mitre(self.mitre_techniques())
                    .with_principal(&a.caller)
                    .with_evidence(vec![LogEntry::Activity(a.clone())])
            })
            .collect()
    }
}

// ── RT-RBAC-004: Global Admin Assignment ────────────────────────────

pub struct GlobalAdminAssignment;

impl DetectionRule for GlobalAdminAssignment {
    fn id(&self) -> &str {
        "RT-RBAC-004"
    }
    fn title(&self) -> &str {
        "Global Administrator role assigned"
    }
    fn description(&self) -> &str {
        "Highest-privilege directory role assigned to a principal"
    }
    fn severity(&self) -> Severity {
        Severity::Critical
    }
    fn mitre_techniques(&self) -> Vec<String> {
        vec!["T1098.001".into()]
    }

    fn evaluate(&self, logs: &[LogEntry]) -> Vec<Finding> {
        activity_entries(logs)
            .into_iter()
            .filter(|a| {
                is_role_assignment(&a.operation_name)
                    && a.status == "Succeeded"
                    && a.properties
                        .to_string()
                        .contains("62e90394-69f5-4237-9190-012177145e10") // Global Admin role ID
            })
            .map(|a| {
                Finding::new(self.id(), self.title(), self.severity())
                    .with_description(format!("{} assigned Global Administrator", a.caller))
                    .with_mitre(self.mitre_techniques())
                    .with_principal(&a.caller)
                    .with_evidence(vec![LogEntry::Activity(a.clone())])
            })
            .collect()
    }
}

// ── RT-RBAC-005: Service Principal Credential Addition ──────────────

pub struct SpCredentialAddition;

impl DetectionRule for SpCredentialAddition {
    fn id(&self) -> &str {
        "RT-RBAC-005"
    }
    fn title(&self) -> &str {
        "Service principal credential added"
    }
    fn description(&self) -> &str {
        "New credential (password/cert) added to a service principal"
    }
    fn severity(&self) -> Severity {
        Severity::High
    }
    fn mitre_techniques(&self) -> Vec<String> {
        vec!["T1098.001".into()]
    }

    fn evaluate(&self, logs: &[LogEntry]) -> Vec<Finding> {
        activity_entries(logs)
            .into_iter()
            .filter(|a| {
                (a.operation_name.contains("servicePrincipals")
                    && a.operation_name.contains("credentials"))
                    || a.operation_name.contains("addPassword")
                    || a.operation_name.contains("addKey")
            })
            .filter(|a| a.status == "Succeeded")
            .map(|a| {
                Finding::new(self.id(), self.title(), self.severity())
                    .with_description(format!("{} added credential to SP", a.caller))
                    .with_mitre(self.mitre_techniques())
                    .with_principal(&a.caller)
                    .with_evidence(vec![LogEntry::Activity(a.clone())])
            })
            .collect()
    }
}

// ── RT-RBAC-006: Conditional Access Policy Disabled ─────────────────

pub struct ConditionalAccessDisabled;

impl DetectionRule for ConditionalAccessDisabled {
    fn id(&self) -> &str {
        "RT-RBAC-006"
    }
    fn title(&self) -> &str {
        "Conditional access policy disabled"
    }
    fn description(&self) -> &str {
        "A conditional access policy was disabled or deleted"
    }
    fn severity(&self) -> Severity {
        Severity::High
    }
    fn mitre_techniques(&self) -> Vec<String> {
        vec!["T1562.001".into()]
    }

    fn evaluate(&self, logs: &[LogEntry]) -> Vec<Finding> {
        activity_entries(logs)
            .into_iter()
            .filter(|a| {
                a.operation_name.contains("conditionalAccess")
                    && (a.operation_name.contains("delete") || {
                        a.properties
                            .get("state")
                            .and_then(|v| v.as_str())
                            .is_some_and(|s| s == "disabled")
                    })
            })
            .map(|a| {
                Finding::new(self.id(), self.title(), self.severity())
                    .with_description(format!("{} disabled conditional access policy", a.caller))
                    .with_mitre(self.mitre_techniques())
                    .with_principal(&a.caller)
            })
            .collect()
    }
}

/// Returns all RBAC detection rules.
pub fn rules() -> Vec<Box<dyn DetectionRule>> {
    vec![
        Box::new(RoleAssignmentBurst::default()),
        Box::new(SelfElevation),
        Box::new(DangerousCustomRole),
        Box::new(GlobalAdminAssignment),
        Box::new(SpCredentialAddition),
        Box::new(ConditionalAccessDisabled),
    ]
}

#[cfg(test)]
#[path = "rbac_tests.rs"]
mod tests;
