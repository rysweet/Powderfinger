//! Static compliance mapping data — CWE → framework controls.
//!
//! Maps 30 CWEs × 3 frameworks (CIS Azure, NIST 800-53, SOC 2).
//! Data is stored in a LazyLock HashMap for zero-cost runtime access.

use std::collections::HashMap;
use std::sync::LazyLock;

use pf_types::compliance::{ComplianceFramework, ComplianceMapping};

/// (CWE ID, Framework, Control ID, Control Title)
type MappingTuple = (
    &'static str,
    ComplianceFramework,
    &'static str,
    &'static str,
);

/// All compliance mappings, keyed by CWE ID for fast lookup.
pub static COMPLIANCE_MAP: LazyLock<HashMap<String, Vec<ComplianceMapping>>> =
    LazyLock::new(|| {
        let raw: Vec<MappingTuple> = raw_mappings();
        let mut map: HashMap<String, Vec<ComplianceMapping>> = HashMap::new();
        for (cwe_id, framework, control_id, control_title) in raw {
            map.entry(cwe_id.to_string())
                .or_default()
                .push(ComplianceMapping {
                    cwe_id: cwe_id.to_string(),
                    framework,
                    control_id: control_id.to_string(),
                    control_title: control_title.to_string(),
                });
        }
        map
    });

/// Inverse lookup: framework → set of CWE IDs mapped to it.
pub static FRAMEWORK_TO_CWES: LazyLock<HashMap<ComplianceFramework, Vec<String>>> =
    LazyLock::new(|| {
        let mut map: HashMap<ComplianceFramework, Vec<String>> = HashMap::new();
        for (cwe_id, mappings) in COMPLIANCE_MAP.iter() {
            for m in mappings {
                let entry = map.entry(m.framework.clone()).or_default();
                if !entry.contains(cwe_id) {
                    entry.push(cwe_id.clone());
                }
            }
        }
        // Sort for deterministic output
        for cwes in map.values_mut() {
            cwes.sort();
        }
        map
    });

fn raw_mappings() -> Vec<MappingTuple> {
    vec![
        // --- CWE-79 (XSS) ---
        (
            "CWE-79",
            ComplianceFramework::CisAzure,
            "9.1",
            "Ensure App Service Authentication is set",
        ),
        (
            "CWE-79",
            ComplianceFramework::Nist80053,
            "SI-10",
            "Information Input Validation",
        ),
        (
            "CWE-79",
            ComplianceFramework::Soc2,
            "CC6.1",
            "Logical and Physical Access Controls",
        ),
        // --- CWE-89 (SQL Injection) ---
        (
            "CWE-89",
            ComplianceFramework::CisAzure,
            "4.2.1",
            "Ensure SQL Server Auditing is enabled",
        ),
        (
            "CWE-89",
            ComplianceFramework::Nist80053,
            "SI-10",
            "Information Input Validation",
        ),
        (
            "CWE-89",
            ComplianceFramework::Soc2,
            "CC6.1",
            "Logical and Physical Access Controls",
        ),
        // --- CWE-200 (Information Exposure) ---
        (
            "CWE-200",
            ComplianceFramework::CisAzure,
            "9.2",
            "Ensure web app redirects HTTP to HTTPS",
        ),
        (
            "CWE-200",
            ComplianceFramework::Nist80053,
            "SC-8",
            "Transmission Confidentiality",
        ),
        (
            "CWE-200",
            ComplianceFramework::Soc2,
            "CC6.7",
            "Restrict Transmission and Removal",
        ),
        // --- CWE-250 (Excessive Privileges) ---
        (
            "CWE-250",
            ComplianceFramework::CisAzure,
            "1.23",
            "Ensure custom role has minimal permissions",
        ),
        (
            "CWE-250",
            ComplianceFramework::Nist80053,
            "AC-6",
            "Least Privilege",
        ),
        (
            "CWE-250",
            ComplianceFramework::Soc2,
            "CC6.3",
            "Role-Based Access Controls",
        ),
        // --- CWE-311 (Missing Encryption) ---
        (
            "CWE-311",
            ComplianceFramework::CisAzure,
            "7.1",
            "Ensure storage encryption is enabled",
        ),
        (
            "CWE-311",
            ComplianceFramework::Nist80053,
            "SC-28",
            "Protection of Information at Rest",
        ),
        (
            "CWE-311",
            ComplianceFramework::Soc2,
            "CC6.1",
            "Logical and Physical Access Controls",
        ),
        // --- CWE-326 (Weak Encryption) ---
        (
            "CWE-326",
            ComplianceFramework::CisAzure,
            "7.2",
            "Ensure TLS 1.2+ for storage",
        ),
        (
            "CWE-326",
            ComplianceFramework::Nist80053,
            "SC-13",
            "Cryptographic Protection",
        ),
        (
            "CWE-326",
            ComplianceFramework::Soc2,
            "CC6.1",
            "Logical and Physical Access Controls",
        ),
        // --- CWE-521 (Weak Password) ---
        (
            "CWE-521",
            ComplianceFramework::CisAzure,
            "1.10",
            "Ensure password complexity policy",
        ),
        (
            "CWE-521",
            ComplianceFramework::Nist80053,
            "IA-5",
            "Authenticator Management",
        ),
        (
            "CWE-521",
            ComplianceFramework::Soc2,
            "CC6.1",
            "Logical and Physical Access Controls",
        ),
        // --- CWE-532 (Log Credential Exposure) ---
        (
            "CWE-532",
            ComplianceFramework::CisAzure,
            "5.1.1",
            "Ensure diagnostic logs are enabled",
        ),
        (
            "CWE-532",
            ComplianceFramework::Nist80053,
            "AU-3",
            "Content of Audit Records",
        ),
        (
            "CWE-532",
            ComplianceFramework::Soc2,
            "CC7.2",
            "Monitor System Components",
        ),
        // --- CWE-732 (Incorrect Permission Assignment) ---
        (
            "CWE-732",
            ComplianceFramework::CisAzure,
            "1.23",
            "Ensure custom role has minimal permissions",
        ),
        (
            "CWE-732",
            ComplianceFramework::Nist80053,
            "AC-3",
            "Access Enforcement",
        ),
        (
            "CWE-732",
            ComplianceFramework::Soc2,
            "CC6.3",
            "Role-Based Access Controls",
        ),
        // --- CWE-798 (Hard-Coded Credentials) ---
        (
            "CWE-798",
            ComplianceFramework::CisAzure,
            "8.1",
            "Ensure Key Vault is used for secrets",
        ),
        (
            "CWE-798",
            ComplianceFramework::Nist80053,
            "IA-5",
            "Authenticator Management",
        ),
        (
            "CWE-798",
            ComplianceFramework::Soc2,
            "CC6.1",
            "Logical and Physical Access Controls",
        ),
    ]
}
