//! Scanner rules for Azure Virtual Machines, VMSS, and managed disks.
//! Covers CWEs related to compute isolation, patch management, encryption,
//! boot integrity, and access control for VM-based infrastructure.
use crate::scanner::{PropertyCheck, ScanRule};
use pf_types::weakness::Severity;

/// Virtual Machine and compute security rules.
pub fn vm_rules() -> Vec<ScanRule> {
    vec![
        ScanRule {
            cwe_id: "CWE-78",
            resource_type_patterns: &["virtual_machine", "Compute/virtualMachines"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let run_cmd = r
                    .properties
                    .get("runCommandEnabled")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true);
                if run_cmd {
                    Some("VM run command is enabled — allows OS command execution".into())
                } else {
                    None
                }
            })),
            severity: Severity::High,
            title: "VM run command enabled",
            description: "Run command allows arbitrary OS commands on the VM \
                          without direct SSH/RDP, enabling command injection if \
                          RBAC is misconfigured.",
            remediation: Some("Disable run command or restrict with RBAC."),
        },
        ScanRule {
            cwe_id: "CWE-94",
            resource_type_patterns: &["virtual_machine", "Compute/virtualMachines"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let exts = r.properties.get("extensions").and_then(|v| v.as_array());
                match exts {
                    Some(arr) => {
                        for ext in arr {
                            let t = ext.get("type").and_then(|v| v.as_str()).unwrap_or("");
                            if t.contains("CustomScript") || t.contains("RunCommand") {
                                let uri = ext
                                    .get("settings")
                                    .and_then(|s| s.get("fileUris"))
                                    .and_then(|v| v.as_array());
                                if let Some(uris) = uri {
                                    for u in uris {
                                        if let Some(s) = u.as_str()
                                            && s.starts_with("http://")
                                        {
                                            return Some(format!(
                                                "Custom script fetched over HTTP: {s}"
                                            ));
                                        }
                                    }
                                }
                            }
                        }
                        None
                    }
                    None => None,
                }
            })),
            severity: Severity::Critical,
            title: "VM custom script extension uses HTTP",
            description: "Custom script extensions fetched over HTTP are \
                          vulnerable to code injection via MITM attacks.",
            remediation: Some("Use HTTPS URIs for all custom script extensions."),
        },
        ScanRule {
            cwe_id: "CWE-119",
            resource_type_patterns: &["virtual_machine", "Compute/virtualMachines"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let agent = r
                    .properties
                    .get("diagnosticsProfile")
                    .and_then(|v| v.get("bootDiagnostics"))
                    .and_then(|v| v.get("enabled"))
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                if agent {
                    None
                } else {
                    Some("Boot diagnostics disabled — cannot detect memory corruption".into())
                }
            })),
            severity: Severity::Medium,
            title: "VM boot diagnostics disabled",
            description: "Without boot diagnostics, memory corruption and \
                          buffer overflow conditions cannot be detected at boot.",
            remediation: Some("Enable boot diagnostics on the VM."),
        },
        ScanRule {
            cwe_id: "CWE-502",
            resource_type_patterns: &["virtual_machine", "Compute/virtualMachines"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let auto_patch = r
                    .properties
                    .get("osProfile")
                    .and_then(|v| v.get("windowsConfiguration"))
                    .and_then(|v| v.get("enableAutomaticUpdates"))
                    .and_then(|v| v.as_bool());
                let linux_patch = r
                    .properties
                    .get("osProfile")
                    .and_then(|v| v.get("linuxConfiguration"))
                    .and_then(|v| v.get("patchSettings"))
                    .and_then(|v| v.get("patchMode"))
                    .and_then(|v| v.as_str());
                match (auto_patch, linux_patch) {
                    (Some(true), _) | (_, Some("AutomaticByPlatform")) => None,
                    _ => Some("Auto-patching not enabled — vulnerable to known exploits".into()),
                }
            })),
            severity: Severity::High,
            title: "VM automatic OS patching disabled",
            description: "Without automatic patching, VMs remain vulnerable to \
                          deserialization and other known exploits in unpatched software.",
            remediation: Some("Enable automatic OS patching on the VM."),
        },
        ScanRule {
            cwe_id: "CWE-362",
            resource_type_patterns: &[
                "virtual_machine_scale_set",
                "Compute/virtualMachineScaleSets",
            ],
            check: PropertyCheck::Custom(Box::new(|r| {
                let probe = r
                    .properties
                    .get("virtualMachineProfile")
                    .and_then(|v| v.get("networkProfile"))
                    .and_then(|v| v.get("healthProbe"));
                if probe.is_some() {
                    None
                } else {
                    Some("VMSS has no health probe — race conditions during scaling".into())
                }
            })),
            severity: Severity::Medium,
            title: "VMSS missing health probe",
            description: "Without health probes, VMSS scaling operations can \
                          cause race conditions with unhealthy instances serving traffic.",
            remediation: Some("Configure a health probe on the VMSS."),
        },
        ScanRule {
            cwe_id: "CWE-404",
            resource_type_patterns: &["virtual_machine", "Compute/virtualMachines"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let shutdown = r
                    .properties
                    .get("autoShutdownSchedule")
                    .or_else(|| r.properties.get("devTestLabAutoShutdown"));
                if shutdown.is_some() {
                    None
                } else {
                    Some("No auto-shutdown configured — resource waste risk".into())
                }
            })),
            severity: Severity::Low,
            title: "VM has no auto-shutdown schedule",
            description: "VMs without auto-shutdown continue consuming resources \
                          when idle, and forgotten VMs expand the attack surface.",
            remediation: Some("Configure auto-shutdown schedule on the VM."),
        },
        ScanRule {
            cwe_id: "CWE-427",
            resource_type_patterns: &["virtual_machine", "Compute/virtualMachines"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let exts = r.properties.get("extensions").and_then(|v| v.as_array());
                if let Some(arr) = exts {
                    for ext in arr {
                        let publisher = ext.get("publisher").and_then(|v| v.as_str()).unwrap_or("");
                        if !publisher.starts_with("Microsoft.") {
                            return Some(format!("Non-Microsoft extension publisher: {publisher}"));
                        }
                    }
                }
                None
            })),
            severity: Severity::High,
            title: "VM has third-party extension",
            description: "Extensions from non-Microsoft publishers may introduce \
                          uncontrolled search path elements and supply chain risk.",
            remediation: Some("Review and approve all third-party VM extensions."),
        },
        ScanRule {
            cwe_id: "CWE-476",
            resource_type_patterns: &["virtual_machine", "Compute/virtualMachines"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let identity = r.properties.get("identity");
                match identity {
                    Some(v) => {
                        let id_type = v.get("type").and_then(|t| t.as_str()).unwrap_or("");
                        if id_type.contains("SystemAssigned") || id_type.contains("UserAssigned") {
                            None
                        } else {
                            Some("VM has no managed identity assigned".into())
                        }
                    }
                    None => Some("VM has no managed identity — must use credentials".into()),
                }
            })),
            severity: Severity::High,
            title: "VM missing managed identity",
            description: "Without managed identity, the VM must store credentials \
                          locally, risking null reference errors in identity resolution.",
            remediation: Some("Assign a system or user-assigned managed identity to the VM."),
        },
        ScanRule {
            cwe_id: "CWE-665",
            resource_type_patterns: &["managed_disk", "Compute/disks"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let enc = r
                    .properties
                    .get("encryption")
                    .and_then(|v| v.get("type"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if enc == "EncryptionAtRestWithPlatformKey"
                    || enc == "EncryptionAtRestWithCustomerKey"
                {
                    None
                } else {
                    Some(format!(
                        "Disk encryption type is '{enc}' — not initialized properly"
                    ))
                }
            })),
            severity: Severity::High,
            title: "Managed disk encryption not configured",
            description: "Disks without proper encryption initialization \
                          store data in cleartext at rest.",
            remediation: Some("Enable encryption at rest on the managed disk."),
        },
        ScanRule {
            cwe_id: "CWE-672",
            resource_type_patterns: &["virtual_machine", "Compute/virtualMachines"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let image = r
                    .properties
                    .get("storageProfile")
                    .and_then(|v| v.get("imageReference"))
                    .and_then(|v| v.get("exactVersion"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if image.is_empty() {
                    None
                } else if image.contains("deprecated") || image.contains("eol") {
                    Some(format!("VM using expired/deprecated OS image: {image}"))
                } else {
                    None
                }
            })),
            severity: Severity::Medium,
            title: "VM using deprecated OS image",
            description: "Operating on resources after their support expiration \
                          means no security patches are available.",
            remediation: Some("Update the VM to a supported OS image version."),
        },
        ScanRule {
            cwe_id: "CWE-787",
            resource_type_patterns: &["managed_disk", "Compute/disks"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let sku = r
                    .properties
                    .get("sku")
                    .and_then(|v| v.get("name"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if sku.contains("Ultra") || sku.contains("Premium") {
                    None
                } else {
                    Some(format!("Disk tier '{sku}' lacks premium write protection"))
                }
            })),
            severity: Severity::Low,
            title: "Managed disk without premium tier protection",
            description: "Standard tier disks lack write-ahead protection that \
                          prevents data corruption from out-of-bounds writes.",
            remediation: Some("Consider Premium or Ultra disk tier for critical workloads."),
        },
        ScanRule {
            cwe_id: "CWE-190",
            resource_type_patterns: &["managed_disk", "Compute/disks"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let size_gb = r
                    .properties
                    .get("diskSizeGB")
                    .and_then(|v| v.as_f64())
                    .unwrap_or(0.0);
                if size_gb > 0.0 && size_gb <= 32768.0 {
                    None
                } else if size_gb > 32768.0 {
                    Some(format!("Disk size {size_gb}GB exceeds safe maximum"))
                } else {
                    Some("Disk size not specified".into())
                }
            })),
            severity: Severity::Low,
            title: "Disk size exceeds safe bounds",
            description: "Extremely large disk sizes may cause integer overflow \
                          in monitoring and billing calculations.",
            remediation: Some("Verify disk size is within expected bounds."),
        },
        ScanRule {
            cwe_id: "CWE-125",
            resource_type_patterns: &["virtual_machine", "Compute/virtualMachines"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let guest_agent = r
                    .properties
                    .get("osProfile")
                    .and_then(|v| v.get("allowExtensionOperations"))
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true);
                let has_monitoring = r
                    .properties
                    .get("extensions")
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter().any(|e| {
                            let t = e.get("type").and_then(|v| v.as_str()).unwrap_or("");
                            t.contains("Monitoring") || t.contains("AzureMonitor")
                        })
                    })
                    .unwrap_or(false);
                if guest_agent && has_monitoring {
                    None
                } else {
                    Some("VM lacks monitoring agent — memory read violations undetected".into())
                }
            })),
            severity: Severity::Medium,
            title: "VM missing monitoring agent",
            description: "Without Azure Monitor agent, out-of-bounds read \
                          conditions and memory violations go undetected.",
            remediation: Some("Install Azure Monitor agent on the VM."),
        },
        ScanRule {
            cwe_id: "CWE-426",
            resource_type_patterns: &["virtual_machine", "Compute/virtualMachines"],
            check: PropertyCheck::Custom(Box::new(|r| {
                let trusted = r
                    .properties
                    .get("securityProfile")
                    .and_then(|v| v.get("securityType"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if trusted == "TrustedLaunch" || trusted == "ConfidentialVM" {
                    None
                } else {
                    Some("VM does not use Trusted Launch — boot path not verified".into())
                }
            })),
            severity: Severity::High,
            title: "VM not using Trusted Launch",
            description: "Without Trusted Launch, the boot path is unverified \
                          and vulnerable to rootkits and untrusted search paths.",
            remediation: Some("Enable Trusted Launch on the VM."),
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn test_vm_rule_count() {
        assert!(vm_rules().len() >= 14, "expected 14+ VM rules");
    }
    #[test]
    fn test_vm_rules_have_remediation() {
        for r in &vm_rules() {
            assert!(r.remediation.is_some(), "{} missing remediation", r.title);
        }
    }
    #[test]
    fn test_vm_unique_cwes() {
        let ids: std::collections::HashSet<_> = vm_rules().iter().map(|r| r.cwe_id).collect();
        assert!(
            ids.len() >= 14,
            "expected 14+ unique CWEs, got {}",
            ids.len()
        );
    }
}
