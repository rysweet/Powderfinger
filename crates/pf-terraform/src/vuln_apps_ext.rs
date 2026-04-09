//! Extended vulnerable application catalog — 8 additional CWE apps.
//!
//! Part 2 of the vuln app catalog, covering SSRF, XXE, deserialization,
//! CSRF, file upload, IDOR, open redirect, and code injection.

use crate::vuln_apps::VulnApp;

/// Generate a vulnerable app for an extended CWE, if applicable.
pub fn vuln_app_ext_for_cwe(cwe_id: &str) -> Option<VulnApp> {
    match cwe_id {
        "CWE-918" => Some(ssrf_app()),
        "CWE-611" => Some(xxe_app()),
        "CWE-502" => Some(deserialization_app()),
        "CWE-352" => Some(csrf_app()),
        "CWE-434" => Some(file_upload_app()),
        "CWE-639" => Some(idor_app()),
        "CWE-601" => Some(open_redirect_app()),
        "CWE-94" => Some(code_injection_app()),
        _ => crate::vuln_apps_ext2::vuln_app_ext2_for_cwe(cwe_id),
    }
}

/// CWEs supported by this extension module.
pub fn supported_ext_app_cwes() -> Vec<&'static str> {
    vec![
        "CWE-918", "CWE-611", "CWE-502", "CWE-352", "CWE-434", "CWE-639", "CWE-601", "CWE-94",
    ]
}

fn ssrf_app() -> VulnApp {
    let mut app = VulnApp::new("CWE-918", "ssrf-demo", "SSRF via user-supplied URL");
    app.add_function(
        "fetch",
        r#"const { app } = require('@azure/functions');

app.http('fetch', {
    methods: ['GET', 'POST'],
    authLevel: 'anonymous',
    handler: async (request, context) => {
        const url = request.query.get('url') || '';
        if (!url) return { status: 400, body: 'Missing url parameter' };
        // VULNERABLE: fetches any URL the user supplies, including internal IPs
        const resp = await fetch(url);
        const body = await resp.text();
        return { body, headers: { 'Content-Type': resp.headers.get('content-type') || 'text/plain' } };
    }
});
"#,
    );
    app
}

fn xxe_app() -> VulnApp {
    let mut app = VulnApp::new("CWE-611", "xxe-demo", "XML external entity processing");
    app.add_function(
        "parsexml",
        r#"const { app } = require('@azure/functions');
const { DOMParser } = require('xmldom');

app.http('parsexml', {
    methods: ['POST'],
    authLevel: 'anonymous',
    handler: async (request, context) => {
        const xml = await request.text();
        // VULNERABLE: parses XML with external entity expansion enabled
        const parser = new DOMParser();
        const doc = parser.parseFromString(xml, 'text/xml');
        const root = doc.documentElement;
        return { body: root ? root.textContent : 'empty', headers: { 'Content-Type': 'text/plain' } };
    }
});
"#,
    );
    app
}

fn deserialization_app() -> VulnApp {
    let mut app = VulnApp::new(
        "CWE-502",
        "deser-demo",
        "Unsafe deserialization — prototype pollution",
    );
    app.add_function(
        "merge",
        r#"const { app } = require('@azure/functions');

function deepMerge(target, source) {
    // VULNERABLE: no __proto__ check — allows prototype pollution
    for (const key of Object.keys(source)) {
        if (typeof source[key] === 'object' && source[key] !== null) {
            if (!target[key]) target[key] = {};
            deepMerge(target[key], source[key]);
        } else {
            target[key] = source[key];
        }
    }
    return target;
}

app.http('merge', {
    methods: ['POST'],
    authLevel: 'anonymous',
    handler: async (request, context) => {
        const body = await request.json();
        const config = { theme: 'default', lang: 'en' };
        deepMerge(config, body);
        return { jsonBody: { config, polluted: ({}).isAdmin === true } };
    }
});
"#,
    );
    app
}

fn csrf_app() -> VulnApp {
    let mut app = VulnApp::new("CWE-352", "csrf-demo", "No CSRF token validation");
    app.add_function(
        "transfer",
        r#"const { app } = require('@azure/functions');

app.http('transfer', {
    methods: ['POST'],
    authLevel: 'anonymous',
    handler: async (request, context) => {
        const body = await request.json();
        const { to, amount } = body;
        // VULNERABLE: no CSRF token, origin, or referer validation
        // Any cross-origin form submission can trigger this action
        return {
            jsonBody: { success: true, transferred: amount, to, message: 'Transfer complete' }
        };
    }
});
"#,
    );
    app
}

fn file_upload_app() -> VulnApp {
    let mut app = VulnApp::new("CWE-434", "upload-demo", "Unrestricted file upload");
    app.add_function(
        "upload",
        r#"const { app } = require('@azure/functions');
const fs = require('fs');
const path = require('path');

app.http('upload', {
    methods: ['POST'],
    authLevel: 'anonymous',
    handler: async (request, context) => {
        const filename = request.query.get('filename') || 'file.bin';
        const data = Buffer.from(await request.arrayBuffer());
        // VULNERABLE: no extension or content-type validation — allows .exe, .js, .php, etc.
        const dest = path.join('/home/site/wwwroot/uploads', filename);
        fs.mkdirSync(path.dirname(dest), { recursive: true });
        fs.writeFileSync(dest, data);
        return { jsonBody: { saved: dest, size: data.length } };
    }
});
"#,
    );
    app
}

fn idor_app() -> VulnApp {
    let mut app = VulnApp::new(
        "CWE-639",
        "idor-demo",
        "Direct object reference without authorization check",
    );
    app.add_function(
        "account",
        r#"const { app } = require('@azure/functions');

const accounts = {
    '1001': { id: '1001', owner: 'alice', balance: 5000 },
    '1002': { id: '1002', owner: 'bob',   balance: 12000 },
    '1003': { id: '1003', owner: 'admin', balance: 99999 },
};

app.http('account', {
    methods: ['GET'],
    authLevel: 'anonymous',
    handler: async (request, context) => {
        const id = request.query.get('id') || '';
        // VULNERABLE: no authorization check — any user can access any account by ID
        const acct = accounts[id];
        if (!acct) return { status: 404, body: 'Account not found' };
        return { jsonBody: acct };
    }
});
"#,
    );
    app
}

fn open_redirect_app() -> VulnApp {
    let mut app = VulnApp::new(
        "CWE-601",
        "redirect-demo",
        "Open redirect to user-supplied URL",
    );
    app.add_function(
        "redirect",
        r#"const { app } = require('@azure/functions');

app.http('redirect', {
    methods: ['GET'],
    authLevel: 'anonymous',
    handler: async (request, context) => {
        const target = request.query.get('url') || '/';
        // VULNERABLE: redirects to any URL without validation
        return { status: 302, headers: { 'Location': target } };
    }
});
"#,
    );
    app
}

fn code_injection_app() -> VulnApp {
    let mut app = VulnApp::new("CWE-94", "codeinj-demo", "Code injection via eval()");
    app.add_function(
        "calc",
        r#"const { app } = require('@azure/functions');

app.http('calc', {
    methods: ['GET', 'POST'],
    authLevel: 'anonymous',
    handler: async (request, context) => {
        const expr = request.query.get('expr') || '0';
        // VULNERABLE: eval() executes arbitrary user-supplied code
        let result;
        try {
            result = eval(expr);
        } catch (e) {
            return { status: 400, body: `Error: ${e.message}` };
        }
        return { jsonBody: { expression: expr, result: String(result) } };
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
    fn test_ext_all_supported_cwes_produce_apps() {
        for cwe in supported_ext_app_cwes() {
            let app = vuln_app_ext_for_cwe(cwe);
            assert!(app.is_some(), "Missing app for {cwe}");
            let app = app.unwrap();
            assert!(app.files.contains_key("host.json"));
            assert!(app.files.contains_key("package.json"));
        }
    }

    #[test]
    fn test_ext_unsupported_chains() {
        assert!(vuln_app_ext_for_cwe("CWE-999").is_none());
    }

    #[test]
    fn test_ssrf_app_content() {
        let app = ssrf_app();
        assert_eq!(app.cwe_id, "CWE-918");
        assert!(app.files["src/functions/fetch.js"].contains("fetch(url)"));
    }

    #[test]
    fn test_code_injection_content() {
        let app = code_injection_app();
        assert_eq!(app.cwe_id, "CWE-94");
        assert!(app.files["src/functions/calc.js"].contains("eval("));
    }
}
