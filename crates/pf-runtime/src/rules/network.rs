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

// ── RT-NET-001: NSG Allow-All Inbound Rule ──────────────────────────

pub struct NsgAllowAllInbound;

impl DetectionRule for NsgAllowAllInbound {
    fn id(&self) -> &str {
        "RT-NET-001"
    }
    fn title(&self) -> &str {
        "NSG rule allowing all inbound traffic"
    }
    fn description(&self) -> &str {
        "Network security group rule permits 0.0.0.0/0 inbound"
    }
    fn severity(&self) -> Severity {
        Severity::Critical
    }
    fn mitre_techniques(&self) -> Vec<String> {
        vec!["T1562.007".into()]
    }

    fn evaluate(&self, logs: &[LogEntry]) -> Vec<Finding> {
        activity_entries(logs)
            .into_iter()
            .filter(|a| {
                a.operation_name
                    .contains("Microsoft.Network/networkSecurityGroups/securityRules/write")
                    && a.status == "Succeeded"
                    && {
                        let props = &a.properties;
                        let source = props
                            .get("sourceAddressPrefix")
                            .and_then(|v| v.as_str())
                            .unwrap_or("");
                        let access = props.get("access").and_then(|v| v.as_str()).unwrap_or("");
                        let direction = props
                            .get("direction")
                            .and_then(|v| v.as_str())
                            .unwrap_or("");
                        (source == "*" || source == "0.0.0.0/0")
                            && access == "Allow"
                            && direction == "Inbound"
                    }
            })
            .map(|a| {
                Finding::new(self.id(), self.title(), self.severity())
                    .with_description(format!("{} created allow-all inbound NSG rule", a.caller))
                    .with_mitre(self.mitre_techniques())
                    .with_principal(&a.caller)
                    .with_resource(&a.resource_id)
            })
            .collect()
    }
}

// ── RT-NET-002: VM Created in Unusual Region ────────────────────────

pub struct VmUnusualRegion;

const MINING_REGIONS: &[&str] = &[
    "southafricanorth",
    "southafricawest",
    "brazilsouth",
    "southeastasia",
    "centralindia",
    "koreacentral",
];

impl DetectionRule for VmUnusualRegion {
    fn id(&self) -> &str {
        "RT-NET-002"
    }
    fn title(&self) -> &str {
        "VM created in unusual region"
    }
    fn description(&self) -> &str {
        "Virtual machine provisioned in a region associated with crypto mining"
    }
    fn severity(&self) -> Severity {
        Severity::Medium
    }
    fn mitre_techniques(&self) -> Vec<String> {
        vec!["T1496".into()]
    }

    fn evaluate(&self, logs: &[LogEntry]) -> Vec<Finding> {
        activity_entries(logs)
            .into_iter()
            .filter(|a| {
                a.operation_name
                    .contains("Microsoft.Compute/virtualMachines/write")
                    && a.status == "Succeeded"
            })
            .filter(|a| {
                a.properties
                    .get("location")
                    .and_then(|v| v.as_str())
                    .is_some_and(|loc| {
                        let loc_lower = loc.to_lowercase();
                        MINING_REGIONS.iter().any(|r| loc_lower.contains(r))
                    })
            })
            .map(|a| {
                let region = a
                    .properties
                    .get("location")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown");
                Finding::new(self.id(), self.title(), self.severity())
                    .with_description(format!("{} created VM in {}", a.caller, region))
                    .with_mitre(self.mitre_techniques())
                    .with_principal(&a.caller)
                    .with_resource(&a.resource_id)
            })
            .collect()
    }
}

// ── RT-NET-003: Serial Console Access ───────────────────────────────

pub struct SerialConsoleAccess;

impl DetectionRule for SerialConsoleAccess {
    fn id(&self) -> &str {
        "RT-NET-003"
    }
    fn title(&self) -> &str {
        "VM serial console accessed"
    }
    fn description(&self) -> &str {
        "Serial console provides direct OS access bypassing network controls"
    }
    fn severity(&self) -> Severity {
        Severity::High
    }
    fn mitre_techniques(&self) -> Vec<String> {
        vec!["T1021".into()]
    }

    fn evaluate(&self, logs: &[LogEntry]) -> Vec<Finding> {
        activity_entries(logs)
            .into_iter()
            .filter(|a| {
                a.operation_name.contains("Microsoft.SerialConsole")
                    || a.operation_name.contains("serialconsole")
            })
            .map(|a| {
                Finding::new(self.id(), self.title(), self.severity())
                    .with_description(format!("{} accessed serial console", a.caller))
                    .with_mitre(self.mitre_techniques())
                    .with_principal(&a.caller)
                    .with_resource(&a.resource_id)
            })
            .collect()
    }
}

// ── RT-NET-004: Diagnostic Settings Deleted ─────────────────────────

pub struct DiagnosticSettingsDeleted;

impl DetectionRule for DiagnosticSettingsDeleted {
    fn id(&self) -> &str {
        "RT-NET-004"
    }
    fn title(&self) -> &str {
        "Diagnostic settings deleted"
    }
    fn description(&self) -> &str {
        "Log collection disabled — possible evidence tampering"
    }
    fn severity(&self) -> Severity {
        Severity::Critical
    }
    fn mitre_techniques(&self) -> Vec<String> {
        vec!["T1562.008".into()]
    }

    fn evaluate(&self, logs: &[LogEntry]) -> Vec<Finding> {
        activity_entries(logs)
            .into_iter()
            .filter(|a| {
                a.operation_name.contains("diagnosticSettings/delete") && a.status == "Succeeded"
            })
            .map(|a| {
                Finding::new(self.id(), self.title(), self.severity())
                    .with_description(format!("{} deleted diagnostic settings", a.caller))
                    .with_mitre(self.mitre_techniques())
                    .with_principal(&a.caller)
                    .with_resource(&a.resource_id)
            })
            .collect()
    }
}

// ── RT-NET-005: Resource Group Deleted ───────────────────────────────

pub struct ResourceGroupDeleted;

impl DetectionRule for ResourceGroupDeleted {
    fn id(&self) -> &str {
        "RT-NET-005"
    }
    fn title(&self) -> &str {
        "Resource group deleted"
    }
    fn description(&self) -> &str {
        "Entire resource group removed — potential destructive attack"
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
                a.operation_name
                    .contains("Microsoft.Resources/subscriptions/resourceGroups/delete")
                    && a.status == "Succeeded"
            })
            .map(|a| {
                Finding::new(self.id(), self.title(), self.severity())
                    .with_description(format!("{} deleted resource group", a.caller))
                    .with_mitre(self.mitre_techniques())
                    .with_principal(&a.caller)
                    .with_resource(&a.resource_id)
            })
            .collect()
    }
}

/// Returns all network/infra detection rules.
pub fn rules() -> Vec<Box<dyn DetectionRule>> {
    vec![
        Box::new(NsgAllowAllInbound),
        Box::new(VmUnusualRegion),
        Box::new(SerialConsoleAccess),
        Box::new(DiagnosticSettingsDeleted),
        Box::new(ResourceGroupDeleted),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;

    fn make_activity(op: &str, caller: &str, props: serde_json::Value) -> LogEntry {
        LogEntry::Activity(ActivityLogEntry {
            timestamp: Utc::now(),
            operation_name: op.into(),
            resource_id: "/sub/rg/res".into(),
            caller: caller.into(),
            status: "Succeeded".into(),
            subscription_id: "sub-1".into(),
            correlation_id: None,
            properties: props,
        })
    }

    #[test]
    fn test_nsg_allow_all() {
        let log = make_activity(
            "Microsoft.Network/networkSecurityGroups/securityRules/write",
            "admin@co.com",
            serde_json::json!({
                "sourceAddressPrefix": "*",
                "access": "Allow",
                "direction": "Inbound"
            }),
        );
        assert_eq!(NsgAllowAllInbound.evaluate(&[log]).len(), 1);
    }

    #[test]
    fn test_nsg_deny_no_finding() {
        let log = make_activity(
            "Microsoft.Network/networkSecurityGroups/securityRules/write",
            "admin@co.com",
            serde_json::json!({
                "sourceAddressPrefix": "*",
                "access": "Deny",
                "direction": "Inbound"
            }),
        );
        assert!(NsgAllowAllInbound.evaluate(&[log]).is_empty());
    }

    #[test]
    fn test_vm_unusual_region() {
        let log = make_activity(
            "Microsoft.Compute/virtualMachines/write",
            "dev@co.com",
            serde_json::json!({"location": "southafricanorth"}),
        );
        assert_eq!(VmUnusualRegion.evaluate(&[log]).len(), 1);
    }

    #[test]
    fn test_vm_normal_region() {
        let log = make_activity(
            "Microsoft.Compute/virtualMachines/write",
            "dev@co.com",
            serde_json::json!({"location": "eastus"}),
        );
        assert!(VmUnusualRegion.evaluate(&[log]).is_empty());
    }

    #[test]
    fn test_serial_console() {
        let log = make_activity(
            "Microsoft.SerialConsole/connect/action",
            "admin@co.com",
            serde_json::Value::Null,
        );
        assert_eq!(SerialConsoleAccess.evaluate(&[log]).len(), 1);
    }

    #[test]
    fn test_diagnostic_deleted() {
        let log = make_activity(
            "Microsoft.Insights/diagnosticSettings/delete",
            "attacker@co.com",
            serde_json::Value::Null,
        );
        assert_eq!(DiagnosticSettingsDeleted.evaluate(&[log]).len(), 1);
    }

    #[test]
    fn test_rg_deleted() {
        let log = make_activity(
            "Microsoft.Resources/subscriptions/resourceGroups/delete",
            "attacker@co.com",
            serde_json::Value::Null,
        );
        assert_eq!(ResourceGroupDeleted.evaluate(&[log]).len(), 1);
    }
}
