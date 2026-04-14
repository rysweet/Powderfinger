//! Static data maps for MITRE CWE hierarchy, categories, and Azure resource mappings.

use std::collections::HashMap;

/// MITRE CWE hierarchy: (cwe_id) -> (parent_id, cwe_type).
/// Based on MITRE CWE Research Concepts view (CWE-1000).
pub(crate) fn hierarchy_map() -> HashMap<&'static str, (Option<&'static str>, &'static str)> {
    let mut m = HashMap::new();
    // Top-level classes (no parent)
    m.insert("CWE-20", (None, "Class")); // Improper Input Validation
    m.insert("CWE-200", (None, "Class")); // Exposure of Sensitive Information
    m.insert("CWE-254", (None, "Class")); // Security Features (7PK)
    m.insert("CWE-284", (None, "Class")); // Improper Access Control
    m.insert("CWE-310", (None, "Class")); // Cryptographic Issues
    m.insert("CWE-320", (None, "Class")); // Key Management Errors
    m.insert("CWE-361", (None, "Class")); // Time and State
    m.insert("CWE-388", (None, "Class")); // Error Handling (7PK)
    m.insert("CWE-399", (None, "Class")); // Resource Management Errors
    m.insert("CWE-664", (None, "Class")); // Improper Control of Resource
    m.insert("CWE-682", (None, "Class")); // Incorrect Calculation
    m.insert("CWE-691", (None, "Class")); // Insufficient Control Flow Mgmt
    m.insert("CWE-693", (None, "Class")); // Protection Mechanism Failure
    m.insert("CWE-703", (None, "Class")); // Improper Check/Handling
    m.insert("CWE-707", (None, "Class")); // Improper Neutralization
    m.insert("CWE-710", (None, "Class")); // Improper Adherence to Standards

    // Input Validation hierarchy (CWE-20 children)
    m.insert("CWE-74", (Some("CWE-707"), "Base"));
    m.insert("CWE-75", (Some("CWE-74"), "Base"));
    m.insert("CWE-77", (Some("CWE-74"), "Base"));
    m.insert("CWE-78", (Some("CWE-77"), "Base"));
    m.insert("CWE-79", (Some("CWE-74"), "Base"));
    m.insert("CWE-80", (Some("CWE-79"), "Variant"));
    m.insert("CWE-83", (Some("CWE-79"), "Variant"));
    m.insert("CWE-87", (Some("CWE-79"), "Variant"));
    m.insert("CWE-88", (Some("CWE-78"), "Variant"));
    m.insert("CWE-89", (Some("CWE-74"), "Base"));
    m.insert("CWE-90", (Some("CWE-74"), "Base"));
    m.insert("CWE-91", (Some("CWE-74"), "Base"));
    m.insert("CWE-93", (Some("CWE-74"), "Base"));
    m.insert("CWE-94", (Some("CWE-74"), "Base"));
    m.insert("CWE-95", (Some("CWE-94"), "Variant"));
    m.insert("CWE-96", (Some("CWE-94"), "Variant"));
    m.insert("CWE-97", (Some("CWE-79"), "Variant"));
    m.insert("CWE-98", (Some("CWE-706"), "Base"));
    m.insert("CWE-99", (Some("CWE-74"), "Base"));
    m.insert("CWE-100", (Some("CWE-20"), "Base"));
    m.insert("CWE-113", (Some("CWE-74"), "Base"));
    m.insert("CWE-116", (Some("CWE-707"), "Class"));
    m.insert("CWE-117", (Some("CWE-116"), "Base"));
    m.insert("CWE-138", (Some("CWE-74"), "Base"));

    // Path traversal / file handling
    m.insert("CWE-22", (Some("CWE-20"), "Base"));
    m.insert("CWE-23", (Some("CWE-22"), "Variant"));
    m.insert("CWE-35", (Some("CWE-22"), "Variant"));
    m.insert("CWE-59", (Some("CWE-706"), "Base"));
    m.insert("CWE-73", (Some("CWE-706"), "Base"));

    // Information exposure hierarchy (CWE-200 children)
    m.insert("CWE-201", (Some("CWE-200"), "Base"));
    m.insert("CWE-209", (Some("CWE-200"), "Base"));
    m.insert("CWE-215", (Some("CWE-200"), "Base"));
    m.insert("CWE-312", (Some("CWE-200"), "Base"));
    m.insert("CWE-319", (Some("CWE-200"), "Base"));
    m.insert("CWE-532", (Some("CWE-200"), "Base"));
    m.insert("CWE-538", (Some("CWE-200"), "Base"));
    m.insert("CWE-922", (Some("CWE-200"), "Base"));

    // Access control hierarchy (CWE-284 children)
    m.insert("CWE-250", (Some("CWE-284"), "Base"));
    m.insert("CWE-266", (Some("CWE-284"), "Base"));
    m.insert("CWE-269", (Some("CWE-284"), "Class"));
    m.insert("CWE-276", (Some("CWE-284"), "Base"));
    m.insert("CWE-285", (Some("CWE-284"), "Base"));
    m.insert("CWE-287", (Some("CWE-284"), "Base"));
    m.insert("CWE-288", (Some("CWE-287"), "Base"));
    m.insert("CWE-306", (Some("CWE-287"), "Base"));
    m.insert("CWE-307", (Some("CWE-287"), "Base"));
    m.insert("CWE-308", (Some("CWE-287"), "Base"));
    m.insert("CWE-521", (Some("CWE-287"), "Base"));
    m.insert("CWE-522", (Some("CWE-287"), "Base"));
    m.insert("CWE-613", (Some("CWE-284"), "Base"));
    m.insert("CWE-732", (Some("CWE-284"), "Base"));
    m.insert("CWE-798", (Some("CWE-287"), "Base"));
    m.insert("CWE-862", (Some("CWE-284"), "Base"));
    m.insert("CWE-863", (Some("CWE-284"), "Base"));

    // Cryptographic issues (CWE-310 children)
    m.insert("CWE-311", (Some("CWE-693"), "Class"));
    m.insert("CWE-324", (Some("CWE-320"), "Base"));
    m.insert("CWE-326", (Some("CWE-310"), "Base"));
    m.insert("CWE-327", (Some("CWE-310"), "Base"));
    m.insert("CWE-328", (Some("CWE-327"), "Base"));
    m.insert("CWE-330", (Some("CWE-310"), "Class"));
    m.insert("CWE-338", (Some("CWE-330"), "Base"));
    m.insert("CWE-347", (Some("CWE-345"), "Base"));

    // Network / transport
    m.insert("CWE-295", (Some("CWE-693"), "Base"));
    m.insert("CWE-297", (Some("CWE-295"), "Variant"));
    m.insert("CWE-345", (Some("CWE-693"), "Base"));
    m.insert("CWE-346", (Some("CWE-345"), "Base"));
    m.insert("CWE-352", (Some("CWE-345"), "Base"));
    m.insert("CWE-918", (Some("CWE-441"), "Base"));

    // Resource management (CWE-399 children)
    m.insert("CWE-400", (Some("CWE-399"), "Base"));
    m.insert("CWE-401", (Some("CWE-399"), "Base"));
    m.insert("CWE-404", (Some("CWE-399"), "Base"));
    m.insert("CWE-770", (Some("CWE-400"), "Base"));
    m.insert("CWE-771", (Some("CWE-404"), "Base"));
    m.insert("CWE-772", (Some("CWE-404"), "Base"));

    // Web security
    m.insert("CWE-384", (Some("CWE-287"), "Base"));
    m.insert("CWE-489", (Some("CWE-710"), "Base"));
    m.insert("CWE-601", (Some("CWE-20"), "Base"));
    m.insert("CWE-614", (Some("CWE-311"), "Base"));
    m.insert("CWE-1004", (Some("CWE-732"), "Base"));
    m.insert("CWE-1021", (Some("CWE-451"), "Base"));
    m.insert("CWE-1275", (Some("CWE-346"), "Base"));

    // Miscellaneous important entries
    m.insert("CWE-2", (Some("CWE-710"), "Base"));
    m.insert("CWE-11", (Some("CWE-710"), "Base"));
    m.insert("CWE-13", (Some("CWE-710"), "Base"));
    m.insert("CWE-15", (Some("CWE-20"), "Base"));
    m.insert("CWE-16", (Some("CWE-710"), "Class"));
    m.insert("CWE-183", (Some("CWE-20"), "Base"));
    m.insert("CWE-184", (Some("CWE-20"), "Base"));
    m.insert("CWE-190", (Some("CWE-682"), "Base"));
    m.insert("CWE-191", (Some("CWE-682"), "Base"));
    m.insert("CWE-434", (Some("CWE-669"), "Base"));
    m.insert("CWE-441", (Some("CWE-610"), "Base"));
    m.insert("CWE-451", (Some("CWE-684"), "Base"));
    m.insert("CWE-472", (Some("CWE-20"), "Base"));
    m.insert("CWE-502", (Some("CWE-913"), "Base"));
    m.insert("CWE-611", (Some("CWE-91"), "Base"));
    m.insert("CWE-706", (Some("CWE-707"), "Class"));
    m.insert("CWE-776", (Some("CWE-405"), "Base"));
    m.insert("CWE-830", (Some("CWE-829"), "Base"));
    m.insert("CWE-829", (Some("CWE-669"), "Class"));
    m.insert("CWE-610", (Some("CWE-664"), "Class"));
    m.insert("CWE-669", (Some("CWE-664"), "Class"));
    m.insert("CWE-684", (Some("CWE-710"), "Base"));
    m.insert("CWE-913", (Some("CWE-664"), "Class"));
    m.insert("CWE-405", (Some("CWE-399"), "Base"));

    // OWASP categories mapped as composites
    m.insert("CWE-937", (None, "Category"));
    m.insert("CWE-1032", (None, "Category"));
    m.insert("CWE-1035", (None, "Category"));
    m.insert("CWE-1104", (None, "Category"));

    // Default protection mechanism children
    m.insert("CWE-1188", (Some("CWE-693"), "Base"));
    m.insert("CWE-1173", (Some("CWE-710"), "Base"));
    m.insert("CWE-1174", (Some("CWE-710"), "Base"));
    m.insert("CWE-1216", (Some("CWE-664"), "Base"));
    m.insert("CWE-1220", (Some("CWE-284"), "Base"));
    m
}

/// Map CWE IDs to security domain categories.
pub(crate) fn category_map() -> HashMap<&'static str, &'static str> {
    let mut m = HashMap::new();
    let inject = [
        "CWE-74", "CWE-75", "CWE-77", "CWE-78", "CWE-79", "CWE-80", "CWE-83", "CWE-87", "CWE-88",
        "CWE-89", "CWE-90", "CWE-91", "CWE-93", "CWE-94", "CWE-95", "CWE-96", "CWE-97", "CWE-98",
        "CWE-99", "CWE-113", "CWE-116", "CWE-117", "CWE-138", "CWE-502", "CWE-611", "CWE-707",
        "CWE-706", "CWE-776",
    ];
    for id in inject {
        m.insert(id, "injection");
    }
    let auth = [
        "CWE-287", "CWE-288", "CWE-306", "CWE-307", "CWE-308", "CWE-384", "CWE-521", "CWE-522",
        "CWE-613", "CWE-798",
    ];
    for id in auth {
        m.insert(id, "authentication");
    }
    let access = [
        "CWE-250", "CWE-266", "CWE-269", "CWE-276", "CWE-284", "CWE-285", "CWE-732", "CWE-862",
        "CWE-863", "CWE-1004", "CWE-1220",
    ];
    for id in access {
        m.insert(id, "access-control");
    }
    let crypto = [
        "CWE-310", "CWE-311", "CWE-320", "CWE-324", "CWE-326", "CWE-327", "CWE-328", "CWE-330",
        "CWE-338", "CWE-347",
    ];
    for id in crypto {
        m.insert(id, "crypto");
    }
    let info = [
        "CWE-200", "CWE-201", "CWE-209", "CWE-215", "CWE-312", "CWE-319", "CWE-532", "CWE-538",
        "CWE-922",
    ];
    for id in info {
        m.insert(id, "info-exposure");
    }
    let web = [
        "CWE-295", "CWE-297", "CWE-345", "CWE-346", "CWE-352", "CWE-489", "CWE-601", "CWE-614",
        "CWE-918", "CWE-1021", "CWE-1275",
    ];
    for id in web {
        m.insert(id, "web-security");
    }
    let resource = [
        "CWE-399", "CWE-400", "CWE-401", "CWE-404", "CWE-770", "CWE-771", "CWE-772", "CWE-405",
    ];
    for id in resource {
        m.insert(id, "resource-management");
    }
    let input = [
        "CWE-20", "CWE-22", "CWE-23", "CWE-35", "CWE-59", "CWE-73", "CWE-100", "CWE-183",
        "CWE-184", "CWE-434", "CWE-472",
    ];
    for id in input {
        m.insert(id, "input-validation");
    }
    let config = [
        "CWE-2", "CWE-11", "CWE-13", "CWE-15", "CWE-16", "CWE-710", "CWE-1173", "CWE-1174",
        "CWE-1188", "CWE-1216", "CWE-684",
    ];
    for id in config {
        m.insert(id, "configuration");
    }
    m
}

/// Map CWEs to relevant Azure resource types.
pub(crate) fn azure_resource_map() -> HashMap<&'static str, Vec<&'static str>> {
    let mut m = HashMap::new();
    let web_app = vec!["Microsoft.Web/sites", "Microsoft.Web/serverfarms"];
    let storage = vec!["Microsoft.Storage/storageAccounts"];
    let sql = vec!["Microsoft.Sql/servers", "Microsoft.Sql/servers/databases"];
    let kv = vec!["Microsoft.KeyVault/vaults"];
    let nsg = vec!["Microsoft.Network/networkSecurityGroups"];
    let iam = vec![
        "Microsoft.Authorization/roleAssignments",
        "Microsoft.ManagedIdentity/userAssignedIdentities",
    ];

    // Injection → Web apps + SQL
    for id in ["CWE-74", "CWE-77", "CWE-78", "CWE-79", "CWE-89", "CWE-94"] {
        m.insert(id, [web_app.as_slice(), sql.as_slice()].concat());
    }
    // XSS variants → Web apps
    for id in ["CWE-80", "CWE-83", "CWE-87", "CWE-97", "CWE-113", "CWE-116"] {
        m.insert(id, web_app.clone());
    }
    // SQL injection variants
    for id in ["CWE-89", "CWE-90", "CWE-91", "CWE-943"] {
        m.insert(id, sql.clone());
    }
    // Information exposure → Storage + Key Vault
    for id in ["CWE-200", "CWE-312", "CWE-532", "CWE-922"] {
        m.insert(id, [storage.as_slice(), kv.as_slice()].concat());
    }
    // Transport security → Web apps
    for id in ["CWE-295", "CWE-319", "CWE-326", "CWE-327", "CWE-614"] {
        m.insert(id, web_app.clone());
    }
    // Access control → IAM + Key Vault
    for id in [
        "CWE-250", "CWE-266", "CWE-276", "CWE-284", "CWE-862", "CWE-863",
    ] {
        m.insert(id, [iam.as_slice(), kv.as_slice()].concat());
    }
    // Authentication → Web apps + IAM
    for id in ["CWE-287", "CWE-306", "CWE-307", "CWE-522", "CWE-798"] {
        m.insert(id, [web_app.as_slice(), iam.as_slice()].concat());
    }
    // Crypto → Key Vault + Storage
    for id in ["CWE-310", "CWE-311", "CWE-324", "CWE-330", "CWE-338"] {
        m.insert(id, [kv.as_slice(), storage.as_slice()].concat());
    }
    // Network exposure
    for id in ["CWE-284", "CWE-693", "CWE-918"] {
        m.insert(id, [nsg.as_slice(), web_app.as_slice()].concat());
    }
    // DoS → all resource types
    m.insert(
        "CWE-400",
        vec![
            "Microsoft.Web/sites",
            "Microsoft.ApiManagement/service",
            "Microsoft.Cdn/profiles",
        ],
    );
    // Misconfiguration → broad
    for id in ["CWE-16", "CWE-1188", "CWE-489"] {
        m.insert(id, web_app.clone());
    }
    m
}
