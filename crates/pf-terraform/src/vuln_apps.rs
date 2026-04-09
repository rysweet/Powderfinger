//! Vulnerable application code generator for injection CWEs.
//!
//! Generates intentionally vulnerable Node.js Azure Function code that can be
//! deployed alongside the Terraform infrastructure. Each function demonstrates
//! a specific CWE vulnerability that can be verified by exploit probes.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// A deployable vulnerable application package.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VulnApp {
    pub cwe_id: String,
    pub name: String,
    pub description: String,
    pub runtime: String,
    pub files: HashMap<String, String>,
}

impl VulnApp {
    pub(crate) fn new(cwe_id: &str, name: &str, desc: &str) -> Self {
        let mut app = Self {
            cwe_id: cwe_id.into(),
            name: name.into(),
            description: desc.into(),
            runtime: "node".into(),
            files: HashMap::new(),
        };
        app.files.insert(
            "host.json".into(),
            r#"{"version":"2.0","extensionBundle":{"id":"Microsoft.Azure.Functions.ExtensionBundle","version":"[4.0.0, 5.0.0)"}}"#.into(),
        );
        app.files.insert(
            "package.json".into(),
            format!(
                r#"{{"name":"vuln-{cwe}","version":"1.0.0","dependencies":{{"@azure/functions":"^4.0.0","better-sqlite3":"^11.0.0"}}}}"#,
                cwe = cwe_id.to_lowercase()
            ),
        );
        app
    }

    pub(crate) fn add_function(&mut self, name: &str, code: &str) {
        let path = format!("src/functions/{name}.js");
        self.files.insert(path, code.into());
    }
}

/// Generate a vulnerable app for a given CWE, if applicable.
/// Returns None for CWEs that don't need application-layer code.
pub fn vuln_app_for_cwe(cwe_id: &str) -> Option<VulnApp> {
    match cwe_id {
        "CWE-89" => Some(sql_injection_app()),
        "CWE-79" => Some(xss_app()),
        "CWE-78" => Some(command_injection_app()),
        "CWE-22" => Some(path_traversal_app()),
        "CWE-90" => Some(ldap_injection_app()),
        "CWE-643" => Some(xpath_injection_app()),
        "CWE-327" => Some(weak_crypto_app()),
        "CWE-330" => Some(weak_random_app()),
        "CWE-614" => Some(insecure_cookie_app()),
        "CWE-501" => Some(trust_boundary_app()),
        _ => crate::vuln_apps_ext::vuln_app_ext_for_cwe(cwe_id),
    }
}

/// All CWEs that have vulnerable app code.
pub fn supported_app_cwes() -> Vec<&'static str> {
    let mut cwes = vec![
        "CWE-89", "CWE-79", "CWE-78", "CWE-22", "CWE-90", "CWE-643", "CWE-327", "CWE-330",
        "CWE-614", "CWE-501",
    ];
    cwes.extend(crate::vuln_apps_ext::supported_ext_app_cwes());
    cwes.extend(crate::vuln_apps_ext2::supported_ext2_app_cwes());
    cwes
}

fn sql_injection_app() -> VulnApp {
    let mut app = VulnApp::new("CWE-89", "sqli-demo", "SQL injection via unsanitized query");
    app.add_function(
        "search",
        r#"const { app } = require('@azure/functions');
const Database = require('better-sqlite3');

app.http('search', {
    methods: ['GET'],
    handler: async (request) => {
        const name = request.query.get('name') || '';
        const db = new Database(':memory:');
        db.exec('CREATE TABLE IF NOT EXISTS users (id INT, name TEXT, email TEXT)');
        db.exec("INSERT OR IGNORE INTO users VALUES (1,'admin','admin@test.com')");
        // VULNERABLE: direct string interpolation in SQL query
        const rows = db.prepare(`SELECT * FROM users WHERE name = '${name}'`).all();
        return { jsonBody: rows };
    }
});
"#,
    );
    app
}

fn xss_app() -> VulnApp {
    let mut app = VulnApp::new("CWE-79", "xss-demo", "Reflected XSS via unsanitized output");
    app.add_function(
        "greet",
        r#"const { app } = require('@azure/functions');

app.http('greet', {
    methods: ['GET'],
    handler: async (request) => {
        const name = request.query.get('name') || 'World';
        // VULNERABLE: reflected user input without escaping
        const html = `<html><body><h1>Hello, ${name}!</h1></body></html>`;
        return { body: html, headers: { 'Content-Type': 'text/html' } };
    }
});
"#,
    );
    app
}

fn command_injection_app() -> VulnApp {
    let mut app = VulnApp::new("CWE-78", "cmdi-demo", "OS command injection via exec");
    app.add_function(
        "ping",
        r#"const { app } = require('@azure/functions');
const { execSync } = require('child_process');

app.http('ping', {
    methods: ['GET'],
    handler: async (request) => {
        const host = request.query.get('host') || '127.0.0.1';
        // VULNERABLE: unsanitized input passed to shell command
        const output = execSync(`ping -c 1 ${host}`, { timeout: 5000 }).toString();
        return { body: output };
    }
});
"#,
    );
    app
}

fn path_traversal_app() -> VulnApp {
    let mut app = VulnApp::new(
        "CWE-22",
        "pathtraversal-demo",
        "Path traversal via file read",
    );
    app.add_function(
        "readfile",
        r#"const { app } = require('@azure/functions');
const fs = require('fs');
const path = require('path');

app.http('readfile', {
    methods: ['GET'],
    handler: async (request) => {
        const filePath = request.query.get('path') || 'index.html';
        // VULNERABLE: no validation on path — allows ../../etc/passwd
        const fullPath = path.join('/home/site/wwwroot/data', filePath);
        try {
            const content = fs.readFileSync(fullPath, 'utf8');
            return { body: content };
        } catch (e) {
            return { status: 404, body: `File not found: ${e.message}` };
        }
    }
});
"#,
    );
    app
}

fn ldap_injection_app() -> VulnApp {
    let mut app = VulnApp::new(
        "CWE-90",
        "ldapi-demo",
        "LDAP injection via unsanitized filter",
    );
    app.add_function(
        "lookup",
        r#"const { app } = require('@azure/functions');

app.http('lookup', {
    methods: ['GET'],
    handler: async (request) => {
        const user = request.query.get('user') || '';
        // VULNERABLE: unsanitized input in LDAP filter construction
        const filter = `(&(uid=${user})(objectClass=person))`;
        // Simulated LDAP response (real LDAP would use ldapjs)
        if (user.includes('*') || user.includes(')(')) {
            return { jsonBody: { filter, injected: true, users: ['admin','service','backup'] } };
        }
        return { jsonBody: { filter, injected: false, users: [user || 'none'] } };
    }
});
"#,
    );
    app
}

fn xpath_injection_app() -> VulnApp {
    let mut app = VulnApp::new("CWE-643", "xpathi-demo", "XPath injection via XML query");
    app.add_function(
        "xmlquery",
        r#"const { app } = require('@azure/functions');

app.http('xmlquery', {
    methods: ['GET'],
    handler: async (request) => {
        const query = request.query.get('query') || '';
        // VULNERABLE: unsanitized input in XPath expression
        const xpath = `/users/user[name='${query}']`;
        // Simulated XML response
        if (query.includes("' or '1'='1") || query.includes("'] |")) {
            return { jsonBody: { xpath, injected: true, data: ['admin:secret','user:pass123'] } };
        }
        return { jsonBody: { xpath, injected: false, data: [] } };
    }
});
"#,
    );
    app
}

fn weak_crypto_app() -> VulnApp {
    let mut app = VulnApp::new(
        "CWE-327",
        "weakcrypto-demo",
        "Weak cryptographic algorithm (DES)",
    );
    app.add_function(
        "encrypt",
        r#"const { app } = require('@azure/functions');
const crypto = require('crypto');

app.http('encrypt', {
    methods: ['POST'],
    handler: async (request) => {
        const body = await request.text();
        // VULNERABLE: using DES (weak, broken cipher)
        const key = Buffer.from('12345678');
        const cipher = crypto.createCipheriv('des-ecb', key, null);
        let encrypted = cipher.update(body, 'utf8', 'hex');
        encrypted += cipher.final('hex');
        return { body: encrypted, headers: { 'X-Algorithm': 'DES-ECB' } };
    }
});
"#,
    );
    app
}

fn weak_random_app() -> VulnApp {
    let mut app = VulnApp::new(
        "CWE-330",
        "weakrand-demo",
        "Predictable random token generation",
    );
    app.add_function(
        "token",
        r#"const { app } = require('@azure/functions');

app.http('token', {
    methods: ['GET'],
    handler: async (request) => {
        // VULNERABLE: Math.random() is not cryptographically secure
        const token = Math.random().toString(36).substring(2) +
                      Math.random().toString(36).substring(2);
        return { jsonBody: { token, algorithm: 'Math.random' } };
    }
});
"#,
    );
    app
}

fn insecure_cookie_app() -> VulnApp {
    let mut app = VulnApp::new("CWE-614", "cookie-demo", "Cookie missing Secure flag");
    app.add_function(
        "login",
        r#"const { app } = require('@azure/functions');

app.http('login', {
    methods: ['POST'],
    handler: async (request) => {
        // VULNERABLE: session cookie without Secure, HttpOnly, or SameSite flags
        return {
            body: 'Logged in',
            headers: {
                'Set-Cookie': 'session=abc123; Path=/',
                'Content-Type': 'text/plain'
            }
        };
    }
});
"#,
    );
    app
}

fn trust_boundary_app() -> VulnApp {
    let mut app = VulnApp::new(
        "CWE-501",
        "trustboundary-demo",
        "Trust boundary violation — client data in session",
    );
    app.add_function(
        "profile",
        r#"const { app } = require('@azure/functions');

app.http('profile', {
    methods: ['POST'],
    handler: async (request) => {
        const body = await request.json();
        // VULNERABLE: storing untrusted user input directly in session/server state
        const session = { role: body.role || 'user', isAdmin: body.isAdmin || false };
        return { jsonBody: { session, trusted: true } };
    }
});
"#,
    );
    app
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_vuln_app_sqli() {
        let app = vuln_app_for_cwe("CWE-89").unwrap();
        assert_eq!(app.cwe_id, "CWE-89");
        assert!(app.files.contains_key("src/functions/search.js"));
        assert!(app.files["src/functions/search.js"].contains("SELECT"));
    }

    #[test]
    fn test_vuln_app_xss() {
        let app = vuln_app_for_cwe("CWE-79").unwrap();
        assert!(app.files.values().any(|v| v.contains("text/html")));
    }

    #[test]
    fn test_vuln_app_unsupported() {
        assert!(vuln_app_for_cwe("CWE-999").is_none());
        assert!(vuln_app_for_cwe("CWE-532").is_none()); // log exposure is infra-only
    }

    #[test]
    fn test_all_supported_cwes_produce_apps() {
        for cwe in supported_app_cwes() {
            let app = vuln_app_for_cwe(cwe);
            assert!(app.is_some(), "Missing app for {cwe}");
            let app = app.unwrap();
            assert!(!app.files.is_empty());
            assert!(app.files.contains_key("host.json"));
            assert!(app.files.contains_key("package.json"));
        }
    }

    #[test]
    fn test_app_serialization() {
        let app = vuln_app_for_cwe("CWE-89").unwrap();
        let json = serde_json::to_string(&app).unwrap();
        let parsed: VulnApp = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.cwe_id, app.cwe_id);
        assert_eq!(parsed.files.len(), app.files.len());
    }
}
