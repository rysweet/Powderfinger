//! Library of 25+ killchain templates modeling real-world attack patterns.
//!
//! Each template references CWE IDs from the supported 100 CWEs and maps to
//! killchain phases from the MITRE ATT&CK framework.

use pf_types::killchain::KillchainPhase;
use serde::{Deserialize, Serialize};

/// A killchain template definition from the library.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct KillchainTemplate {
    pub id: String,
    pub name: String,
    pub description: String,
    pub category: String,
    pub steps: Vec<KillchainStepDef>,
}

/// A single step in a killchain template.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct KillchainStepDef {
    pub cwe_id: String,
    pub phase: KillchainPhase,
    pub description: String,
    /// MITRE ATT&CK technique IDs associated with this step's CWE.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mitre_techniques: Vec<String>,
}

/// Compact chain-builder to keep data tables readable.
macro_rules! kc {
    ($id:expr, $name:expr, $desc:expr, $cat:expr, [ $(($cwe:expr, $ph:ident, $sd:expr)),+ $(,)? ]) => {
        KillchainTemplate {
            id: $id.into(), name: $name.into(),
            description: $desc.into(), category: $cat.into(),
            steps: vec![$( KillchainStepDef {
                cwe_id: $cwe.into(), phase: KillchainPhase::$ph, description: $sd.into(),
                mitre_techniques: vec![],
            }),+],
        }
    };
}

/// Returns all 31 killchain templates covering 9 attack-pattern families.
#[rustfmt::skip]
pub fn all_library_chains() -> Vec<KillchainTemplate> {
    vec![
    // ── Credential Theft (4) ─────────────────────────────────────────
    kc!("CT-01","Password Spray to Data Access",
        "Password spray exploits weak auth, harvests creds, accesses data","Credential Theft",[
        ("CWE-307",InitialAccess,"Brute-force password spray against weak lockout"),
        ("CWE-521",CredentialAccess,"Exploit weak password policy"),
        ("CWE-522",CredentialAccess,"Harvest insufficiently protected credentials"),
        ("CWE-200",Collection,"Access exposed sensitive information"),
    ]),
    kc!("CT-02","Credential Stuffing via Hardcoded Secrets",
        "Hardcoded creds enable session fixation and persistent access","Credential Theft",[
        ("CWE-798",InitialAccess,"Exploit hard-coded credentials"),
        ("CWE-384",CredentialAccess,"Session fixation to hijack session"),
        ("CWE-613",Persistence,"Exploit insufficient session expiration"),
        ("CWE-200",Exfiltration,"Exfiltrate exposed data"),
    ]),
    kc!("CT-03","Phishing to Credential Harvest",
        "Open redirect captures creds transmitted in cleartext","Credential Theft",[
        ("CWE-601",InitialAccess,"Open redirect to phishing page"),
        ("CWE-522",CredentialAccess,"Capture insufficiently protected creds"),
        ("CWE-319",Collection,"Intercept cleartext credential transmission"),
        ("CWE-284",LateralMovement,"Use stolen creds to move laterally"),
    ]),
    kc!("CT-04","Weak Auth to Account Takeover",
        "Broken auth enables token forgery and privilege escalation","Credential Theft",[
        ("CWE-287",InitialAccess,"Bypass improper authentication"),
        ("CWE-345",CredentialAccess,"Forge unverified authentication token"),
        ("CWE-565",Persistence,"Persist via manipulated cookies"),
        ("CWE-639",PrivilegeEscalation,"IDOR to escalate to other accounts"),
    ]),
    // ── Privilege Escalation (4) ─────────────────────────────────────
    kc!("PE-01","Permission Misconfig to Admin",
        "Default perms lead to improper privilege assignment","Privilege Escalation",[
        ("CWE-276",InitialAccess,"Exploit incorrect default permissions"),
        ("CWE-269",Discovery,"Discover improper privilege management"),
        ("CWE-250",PrivilegeEscalation,"Execute with unnecessary privileges"),
        ("CWE-732",Persistence,"Persist via incorrect permission assignment"),
    ]),
    kc!("PE-02","IDOR to Privilege Abuse",
        "Insecure direct object ref leads to missing authz bypass","Privilege Escalation",[
        ("CWE-639",InitialAccess,"Exploit IDOR to access other resources"),
        ("CWE-862",Discovery,"Discover missing authorization checks"),
        ("CWE-266",PrivilegeEscalation,"Abuse incorrect privilege assignment"),
        ("CWE-284",Impact,"Full access via improper access control"),
    ]),
    kc!("PE-03","Group Ownership Escalation",
        "Improper auth leads to group takeover and data access","Privilege Escalation",[
        ("CWE-287",InitialAccess,"Bypass improper authentication"),
        ("CWE-285",Discovery,"Find improper authorization gaps"),
        ("CWE-1220",PrivilegeEscalation,"Exploit coarse access control granularity"),
        ("CWE-269",Persistence,"Maintain improper privilege assignment"),
        ("CWE-200",Collection,"Access sensitive information"),
    ]),
    kc!("PE-04","Default Credentials to Service Admin",
        "Hard-coded passwords enable service account takeover","Privilege Escalation",[
        ("CWE-798",InitialAccess,"Login with hard-coded credentials"),
        ("CWE-259",CredentialAccess,"Exploit hard-coded password"),
        ("CWE-250",PrivilegeEscalation,"Escalate via unnecessary privileges"),
    ]),
    // ── Lateral Movement (4) ─────────────────────────────────────────
    kc!("LM-01","Managed Identity Pivot",
        "Compromised host pivots via managed identity to SSRF","Lateral Movement",[
        ("CWE-287",InitialAccess,"Bypass authentication on initial host"),
        ("CWE-306",Discovery,"Find unauthenticated critical functions"),
        ("CWE-441",LateralMovement,"Pivot via unintended proxy/intermediary"),
        ("CWE-918",Collection,"SSRF to access internal resources"),
    ]),
    kc!("LM-02","Key Vault Secret Extraction Pivot",
        "Log exposure reveals secrets enabling lateral movement","Lateral Movement",[
        ("CWE-522",InitialAccess,"Access insufficiently protected creds"),
        ("CWE-532",Discovery,"Find secrets in log files"),
        ("CWE-312",CredentialAccess,"Extract cleartext stored secrets"),
        ("CWE-284",LateralMovement,"Move laterally with stolen secrets"),
        ("CWE-200",Collection,"Collect exposed data from new targets"),
    ]),
    kc!("LM-03","App Registration Cross-Tenant Pivot",
        "Incorrect authz on app reg enables cross-tenant access","Lateral Movement",[
        ("CWE-863",InitialAccess,"Exploit incorrect authorization"),
        ("CWE-269",Discovery,"Enumerate privilege management gaps"),
        ("CWE-346",LateralMovement,"Bypass origin validation for cross-tenant"),
        ("CWE-1275",Persistence,"Persist via improper SameSite cookie"),
    ]),
    kc!("LM-04","Network Segmentation Bypass",
        "Access control flaws allow host hopping via proxy abuse","Lateral Movement",[
        ("CWE-284",InitialAccess,"Exploit improper access control"),
        ("CWE-668",Discovery,"Find resources exposed to wrong sphere"),
        ("CWE-441",LateralMovement,"Hop hosts via unintended proxy"),
        ("CWE-311",Collection,"Intercept unencrypted sensitive data"),
    ]),
    // ── Data Exfiltration (4) ────────────────────────────────────────
    kc!("DE-01","Storage Account Blob Exfiltration",
        "Misconfigured storage exposes blobs for mass exfil","Data Exfiltration",[
        ("CWE-276",InitialAccess,"Exploit incorrect default permissions"),
        ("CWE-552",Discovery,"Discover externally accessible files"),
        ("CWE-311",Collection,"Access unencrypted sensitive data"),
        ("CWE-200",Exfiltration,"Exfiltrate exposed information"),
    ]),
    kc!("DE-02","SQL Injection to Database Dump",
        "SQL injection enables full database extraction","Data Exfiltration",[
        ("CWE-89",InitialAccess,"SQL injection into vulnerable endpoint"),
        ("CWE-200",Discovery,"Enumerate database schema and data"),
        ("CWE-312",Collection,"Dump cleartext stored sensitive data"),
        ("CWE-319",Exfiltration,"Exfiltrate via cleartext channel"),
    ]),
    kc!("DE-03","Log File Secret Harvest",
        "Secrets in logs lead to credential theft and exfiltration","Data Exfiltration",[
        ("CWE-532",Discovery,"Find secrets exposed in log files"),
        ("CWE-538",Collection,"Harvest sensitive info from accessible files"),
        ("CWE-312",CredentialAccess,"Extract cleartext stored credentials"),
        ("CWE-200",Exfiltration,"Exfiltrate harvested secrets"),
    ]),
    kc!("DE-04","API Key Leak to Mass Exfil",
        "Leaked API keys unlock cloud storage for mass download","Data Exfiltration",[
        ("CWE-798",InitialAccess,"Find hard-coded API keys"),
        ("CWE-256",CredentialAccess,"Recover plaintext stored passwords"),
        ("CWE-552",Collection,"Access externally exposed file stores"),
        ("CWE-668",Exfiltration,"Exfil resources exposed to wrong sphere"),
    ]),
    // ── Ransomware (3) ──────────────────────────────────────────────
    kc!("RW-01","Code Injection Ransomware",
        "Code injection leads to command execution and impact","Ransomware",[
        ("CWE-94",InitialAccess,"Inject malicious code via input"),
        ("CWE-78",Execution,"Execute OS commands on target"),
        ("CWE-311",Impact,"Encrypt unprotected sensitive data"),
    ]),
    kc!("RW-02","Deserialization to Ransomware",
        "Untrusted deserialization enables RCE and privilege escalation","Ransomware",[
        ("CWE-502",InitialAccess,"Exploit deserialization of untrusted data"),
        ("CWE-94",Execution,"Achieve code execution via injection"),
        ("CWE-250",PrivilegeEscalation,"Escalate via unnecessary privileges"),
        ("CWE-732",Impact,"Modify permissions to lock out users"),
    ]),
    kc!("RW-03","Supply Chain Ransomware",
        "Compromised dependency delivers ransomware payload","Ransomware",[
        ("CWE-829",InitialAccess,"Include code from untrusted source"),
        ("CWE-494",Execution,"Execute unverified downloaded code"),
        ("CWE-78",PrivilegeEscalation,"Escalate via OS command injection"),
        ("CWE-276",Impact,"Modify default permissions for lockout"),
    ]),
    // ── Insider Threat (3) ───────────────────────────────────────────
    kc!("IT-01","Over-Privileged Insider Data Theft",
        "Authorized user abuses excessive privileges to steal data","Insider Threat",[
        ("CWE-269",InitialAccess,"Leverage improper privilege management"),
        ("CWE-250",PrivilegeEscalation,"Abuse unnecessary privileges"),
        ("CWE-862",Collection,"Access data with missing authorization"),
        ("CWE-200",Exfiltration,"Exfiltrate sensitive information"),
    ]),
    kc!("IT-02","Developer Secret Access Sabotage",
        "Developer account accesses secrets and covers tracks","Insider Threat",[
        ("CWE-732",InitialAccess,"Exploit incorrect permission assignment"),
        ("CWE-522",CredentialAccess,"Access insufficiently protected creds"),
        ("CWE-312",Collection,"Harvest cleartext stored secrets"),
        ("CWE-778",DefenseEvasion,"Exploit insufficient logging to hide"),
    ]),
    kc!("IT-03","Admin Abuse with Audit Evasion",
        "Admin abuses privileges while evading audit trails","Insider Threat",[
        ("CWE-269",InitialAccess,"Abuse admin privilege management"),
        ("CWE-778",DefenseEvasion,"Exploit insufficient logging"),
        ("CWE-779",DefenseEvasion,"Manipulate excessive logging data"),
        ("CWE-284",Impact,"Cause impact via improper access control"),
    ]),
    // ── API Abuse (3) ────────────────────────────────────────────────
    kc!("AA-01","API Rate Limit Bypass to Scrape",
        "Missing auth and no rate limits enable mass data scraping","API Abuse",[
        ("CWE-306",InitialAccess,"Access unauthenticated critical API"),
        ("CWE-400",Execution,"Overwhelm via uncontrolled resource use"),
        ("CWE-770",Collection,"Scrape data with no allocation limits"),
        ("CWE-200",Exfiltration,"Exfiltrate scraped sensitive data"),
    ]),
    kc!("AA-02","Broken API Auth to Data Leak",
        "Broken auth enables API enumeration and data extraction","API Abuse",[
        ("CWE-287",InitialAccess,"Bypass improper API authentication"),
        ("CWE-942",Discovery,"Exploit permissive cross-domain policy"),
        ("CWE-639",Collection,"Enumerate data via IDOR"),
        ("CWE-319",Exfiltration,"Exfiltrate via cleartext API channel"),
    ]),
    kc!("AA-03","API Injection to Pivot",
        "Input validation failure leads to command injection and SSRF","API Abuse",[
        ("CWE-20",InitialAccess,"Exploit improper input validation"),
        ("CWE-77",Execution,"Inject commands via API parameters"),
        ("CWE-94",PrivilegeEscalation,"Escalate via code injection"),
        ("CWE-918",LateralMovement,"Pivot via SSRF to internal services"),
    ]),
    // ── Supply Chain (3) ─────────────────────────────────────────────
    kc!("SC-01","Compromised Package Execution",
        "Malicious package enables code execution and persistence","Supply Chain",[
        ("CWE-829",InitialAccess,"Include functionality from untrusted source"),
        ("CWE-494",Execution,"Execute unverified downloaded code"),
        ("CWE-915",Persistence,"Modify object attributes dynamically"),
        ("CWE-470",PrivilegeEscalation,"Select classes via external input"),
    ]),
    kc!("SC-02","Dependency Confusion Exfil",
        "Dependency confusion hijacks build to exfiltrate secrets","Supply Chain",[
        ("CWE-494",InitialAccess,"Install unverified dependency package"),
        ("CWE-829",Execution,"Execute included untrusted functionality"),
        ("CWE-347",Persistence,"Bypass cryptographic signature checks"),
        ("CWE-200",Exfiltration,"Exfiltrate build environment secrets"),
    ]),
    kc!("SC-03","Typosquat Backdoor to Data Theft",
        "Typosquatted package installs backdoor for data theft","Supply Chain",[
        ("CWE-494",InitialAccess,"Install typosquatted package"),
        ("CWE-502",Execution,"Exploit deserialization in backdoor"),
        ("CWE-501",LateralMovement,"Cross trust boundary to other services"),
        ("CWE-312",Exfiltration,"Exfiltrate cleartext stored data"),
    ]),
    // ── Cloud Identity (3) ───────────────────────────────────────────
    kc!("CI-01","Identity Compromise to Resource Takeover",
        "Identity compromise leads to service principal abuse and takeover","Cloud Identity",[
        ("CWE-287",InitialAccess,"Compromise cloud identity authentication"),
        ("CWE-863",Discovery,"Find incorrect authorization on resources"),
        ("CWE-266",PrivilegeEscalation,"Exploit incorrect privilege assignment"),
        ("CWE-1220",LateralMovement,"Move via coarse access control"),
        ("CWE-269",Impact,"Full takeover via privilege management flaw"),
    ]),
    kc!("CI-02","Managed Identity Cross-Resource Abuse",
        "Managed identity enables cross-resource lateral movement","Cloud Identity",[
        ("CWE-306",InitialAccess,"Access unauthenticated identity endpoint"),
        ("CWE-285",Discovery,"Find improper authorization gaps"),
        ("CWE-441",LateralMovement,"Pivot via managed identity proxy"),
        ("CWE-552",Collection,"Access externally exposed resources"),
    ]),
    kc!("CI-03","Consent Grant Persistence Attack",
        "OAuth consent grant enables persistent app permissions","Cloud Identity",[
        ("CWE-862",InitialAccess,"Exploit missing authorization on consent"),
        ("CWE-1021",Execution,"Overlay consent UI to trick user"),
        ("CWE-863",PrivilegeEscalation,"Gain incorrect authorization scope"),
        ("CWE-613",Persistence,"Persist via insufficient session controls"),
    ]),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_library_has_at_least_25_chains() {
        let chains = all_library_chains();
        assert!(
            chains.len() >= 25,
            "Expected ≥25 chains, got {}",
            chains.len()
        );
    }

    #[test]
    fn test_no_empty_steps() {
        for c in all_library_chains() {
            assert!(!c.steps.is_empty(), "Chain {} has no steps", c.id);
            for s in &c.steps {
                assert!(!s.cwe_id.is_empty(), "Empty CWE in chain {}", c.id);
                assert!(!s.description.is_empty(), "Empty desc in chain {}", c.id);
            }
        }
    }

    #[test]
    fn test_all_cwe_ids_are_supported() {
        let supported = pf_terrain::rules::supported_cwes();
        for c in all_library_chains() {
            for s in &c.steps {
                assert!(
                    supported.contains(&s.cwe_id.as_str()),
                    "CWE {} in chain {} not in supported_cwes()",
                    s.cwe_id,
                    c.id,
                );
            }
        }
    }

    #[test]
    fn test_unique_chain_ids() {
        let chains = all_library_chains();
        let mut ids: Vec<&str> = chains.iter().map(|c| c.id.as_str()).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), chains.len(), "Duplicate chain IDs found");
    }

    #[test]
    fn test_all_categories_present() {
        let chains = all_library_chains();
        let cats: std::collections::HashSet<&str> =
            chains.iter().map(|c| c.category.as_str()).collect();
        for e in [
            "Credential Theft",
            "Privilege Escalation",
            "Lateral Movement",
            "Data Exfiltration",
            "Ransomware",
            "Insider Threat",
            "API Abuse",
            "Supply Chain",
            "Cloud Identity",
        ] {
            assert!(cats.contains(e), "Missing category: {e}");
        }
    }

    #[test]
    fn test_steps_have_3_to_6_entries() {
        for c in all_library_chains() {
            let n = c.steps.len();
            assert!(
                (3..=6).contains(&n),
                "Chain {} has {n} steps (expected 3-6)",
                c.id
            );
        }
    }

    #[test]
    fn test_serialization_roundtrip() {
        let chains = all_library_chains();
        let json = serde_json::to_string(&chains).unwrap();
        let parsed: Vec<KillchainTemplate> = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.len(), chains.len());
    }
}
