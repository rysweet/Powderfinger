//! Scanner rules for Azure Compute resources (VMs, VMSS, disks, extensions).
//!
//! Covers CWEs related to virtual machine security, disk encryption,
//! managed identity, boot diagnostics, and extension security.

use crate::scanner::{PropertyCheck, ScanRule};
use pf_types::weakness::Severity;

/// Compute security rules.
pub fn compute_rules() -> Vec<ScanRule> {
    vec![
        ScanRule {
            cwe_id: "CWE-250",
            resource_type_patterns: &["Compute/virtualMachines", "virtual_machine"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let identity = r.properties.get("identity");
                match identity {
                    None => Some("VM has no managed identity configured".into()),
                    Some(v) => {
                        let t = v.get("type").and_then(|t| t.as_str()).unwrap_or("");
                        if t.contains("SystemAssigned") || t.contains("UserAssigned") {
                            None
                        } else {
                            Some("VM managed identity type not configured".into())
                        }
                    }
                }
            })),
            severity: Severity::Medium,
            title: "VM without managed identity",
            description: "VMs without managed identity must use stored \
                          credentials, increasing secret exposure risk.",
            remediation: Some("Enable system-assigned or user-assigned managed identity."),
        },
        ScanRule {
            cwe_id: "CWE-693",
            resource_type_patterns: &["Compute/virtualMachines", "virtual_machine"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let diag = r
                    .properties
                    .get("diagnosticsProfile")
                    .and_then(|v| v.get("bootDiagnostics"))
                    .and_then(|v| v.get("enabled"))
                    .and_then(|v| v.as_bool());
                match diag {
                    Some(true) => None,
                    _ => Some("Boot diagnostics not enabled".into()),
                }
            })),
            severity: Severity::Low,
            title: "VM boot diagnostics disabled",
            description: "Without boot diagnostics, troubleshooting VM \
                          boot failures and detecting tampering is harder.",
            remediation: Some("Enable boot diagnostics on the virtual machine."),
        },
        ScanRule {
            cwe_id: "CWE-665",
            resource_type_patterns: &["Compute/virtualMachines", "virtual_machine"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let os = r
                    .properties
                    .get("storageProfile")
                    .and_then(|v| v.get("osDisk"))
                    .and_then(|v| v.get("managedDisk"));
                match os {
                    Some(_) => None,
                    None => Some("VM uses unmanaged OS disk".into()),
                }
            })),
            severity: Severity::Medium,
            title: "VM using unmanaged disk",
            description: "Unmanaged disks lack built-in encryption at rest \
                          and do not support Azure Disk Encryption easily.",
            remediation: Some("Migrate to managed disks for the VM."),
        },
        ScanRule {
            cwe_id: "CWE-676",
            resource_type_patterns: &["Compute/virtualMachines", "virtual_machine"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let ext = r.properties.get("extensions");
                if let Some(arr) = ext.and_then(|v| v.as_array()) {
                    for e in arr {
                        let t = e
                            .get("properties")
                            .and_then(|p| p.get("type"))
                            .and_then(|t| t.as_str())
                            .unwrap_or("");
                        if t == "CustomScriptExtension" || t == "CustomScript" {
                            return Some(format!("VM has custom script extension: {t}"));
                        }
                    }
                }
                None
            })),
            severity: Severity::Medium,
            title: "VM uses custom script extension",
            description: "Custom script extensions can execute arbitrary code \
                          on the VM, posing a risk if scripts are untrusted.",
            remediation: Some("Review custom script extensions and use Azure Automation instead."),
        },
        ScanRule {
            cwe_id: "CWE-20",
            resource_type_patterns: &["Compute/virtualMachineScaleSets", "vmss"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let auto_upgrade = r
                    .properties
                    .get("upgradePolicy")
                    .and_then(|v| v.get("mode"))
                    .and_then(|v| v.as_str());
                match auto_upgrade {
                    Some("Automatic") => None,
                    Some(m) => Some(format!("VMSS upgrade mode is '{m}', not Automatic")),
                    None => Some("VMSS upgrade policy not configured".into()),
                }
            })),
            severity: Severity::Medium,
            title: "VMSS automatic OS upgrades not enabled",
            description: "Without automatic OS upgrades, scale set instances \
                          may run unpatched and vulnerable OS images.",
            remediation: Some("Set VMSS upgrade policy mode to Automatic."),
        },
        ScanRule {
            cwe_id: "CWE-119",
            resource_type_patterns: &["Compute/virtualMachines", "virtual_machine"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let enc = r
                    .properties
                    .get("securityProfile")
                    .and_then(|v| v.get("encryptionAtHost"))
                    .and_then(|v| v.as_bool());
                match enc {
                    Some(true) => None,
                    _ => Some("Host-based encryption not enabled".into()),
                }
            })),
            severity: Severity::High,
            title: "VM host encryption disabled",
            description: "Without encryption at host, temp disks and caches \
                          are not encrypted, risking data exposure.",
            remediation: Some("Enable encryptionAtHost in the VM security profile."),
        },
        ScanRule {
            cwe_id: "CWE-693",
            resource_type_patterns: &["Compute/virtualMachines", "virtual_machine"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let sec = r
                    .properties
                    .get("securityProfile")
                    .and_then(|v| v.get("securityType"))
                    .and_then(|v| v.as_str());
                match sec {
                    Some("TrustedLaunch") | Some("ConfidentialVM") => None,
                    _ => Some("VM not using Trusted Launch or Confidential VM".into()),
                }
            })),
            severity: Severity::Medium,
            title: "VM without Trusted Launch",
            description: "Trusted Launch protects against boot-level attacks \
                          with Secure Boot, vTPM, and integrity monitoring.",
            remediation: Some("Deploy VMs with securityType set to TrustedLaunch."),
        },
        ScanRule {
            cwe_id: "CWE-732",
            resource_type_patterns: &["Compute/virtualMachines", "virtual_machine"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let os_prof = r
                    .properties
                    .get("osProfile")
                    .and_then(|v| v.get("linuxConfiguration"))
                    .and_then(|v| v.get("disablePasswordAuthentication"))
                    .and_then(|v| v.as_bool());
                match os_prof {
                    Some(true) => None,
                    _ => {
                        if r.properties
                            .get("osProfile")
                            .and_then(|v| v.get("linuxConfiguration"))
                            .is_some()
                        {
                            Some("Linux VM allows password authentication".into())
                        } else {
                            None
                        }
                    }
                }
            })),
            severity: Severity::High,
            title: "Linux VM password authentication enabled",
            description: "Password authentication on Linux VMs is weaker \
                          than SSH key authentication and susceptible to brute force.",
            remediation: Some("Set disablePasswordAuthentication to true; use SSH keys."),
        },
        ScanRule {
            cwe_id: "CWE-778",
            resource_type_patterns: &["Compute/virtualMachines", "virtual_machine"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let auto_shutdown = r.properties.get("autoShutdownSchedule");
                match auto_shutdown {
                    Some(_) => None,
                    None => Some("No auto-shutdown schedule configured".into()),
                }
            })),
            severity: Severity::Low,
            title: "VM without auto-shutdown schedule",
            description: "Dev/test VMs without auto-shutdown may run \
                          unnecessarily, increasing cost and attack surface.",
            remediation: Some("Configure auto-shutdown for non-production VMs."),
        },
        ScanRule {
            cwe_id: "CWE-502",
            resource_type_patterns: &["Compute/virtualMachines", "virtual_machine"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let _ultra = r
                    .properties
                    .get("additionalCapabilities")
                    .and_then(|v| v.get("ultraSSDEnabled"))
                    .and_then(|v| v.as_bool());
                let net_accel = r
                    .properties
                    .get("networkProfile")
                    .and_then(|v| v.get("networkInterfaces"))
                    .and_then(|v| v.as_array())
                    .map(|arr| arr.is_empty())
                    .unwrap_or(true);
                if net_accel {
                    Some("VM has no network interfaces configured".into())
                } else {
                    None
                }
            })),
            severity: Severity::High,
            title: "VM with no network interfaces",
            description: "A VM without network interfaces may indicate \
                          misconfiguration or an orphaned resource.",
            remediation: Some("Attach a network interface or delete the orphaned VM."),
        },
        ScanRule {
            cwe_id: "CWE-787",
            resource_type_patterns: &["Compute/disks", "managed_disk"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let enc = r
                    .properties
                    .get("encryption")
                    .and_then(|v| v.get("type"))
                    .and_then(|v| v.as_str());
                match enc {
                    Some("EncryptionAtRestWithCustomerKey")
                    | Some("EncryptionAtRestWithPlatformAndCustomerKeys") => None,
                    _ => Some("Disk uses platform-managed keys only".into()),
                }
            })),
            severity: Severity::Medium,
            title: "Managed disk without customer-managed key",
            description: "Customer-managed keys provide additional control \
                          over encryption and support key rotation policies.",
            remediation: Some("Configure disk encryption with customer-managed keys."),
        },
        ScanRule {
            cwe_id: "CWE-476",
            resource_type_patterns: &["Compute/availabilitySets", "availability_set"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let fd = r
                    .properties
                    .get("platformFaultDomainCount")
                    .and_then(|v| v.as_f64())
                    .unwrap_or(0.0);
                if fd < 2.0 {
                    Some(format!(
                        "Availability set has only {} fault domains",
                        fd as u32
                    ))
                } else {
                    None
                }
            })),
            severity: Severity::Low,
            title: "Availability set with insufficient fault domains",
            description: "Fewer than 2 fault domains provides no hardware \
                          failure isolation for VMs in the set.",
            remediation: Some("Configure at least 2 fault domains."),
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_compute_rules_count() {
        let rules = compute_rules();
        assert!(
            rules.len() >= 10,
            "expected 10+ compute rules, got {}",
            rules.len()
        );
    }

    #[test]
    fn test_compute_rules_have_remediation() {
        for rule in &compute_rules() {
            assert!(
                rule.remediation.is_some(),
                "Rule {} missing remediation",
                rule.title
            );
        }
    }
}
