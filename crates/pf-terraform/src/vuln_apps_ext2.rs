//! Extended vulnerable application catalog — 7 more CWE apps.
//!
//! Part 3 of the vuln app catalog, covering brute force, session fixation,
//! broken crypto, race conditions, insufficient logging, error info leak,
//! and resource exhaustion.

use crate::vuln_apps::VulnApp;

/// Generate a vulnerable app for an extended-2 CWE, if applicable.
pub fn vuln_app_ext2_for_cwe(cwe_id: &str) -> Option<VulnApp> {
    match cwe_id {
        "CWE-307" => Some(brute_force_app()),
        "CWE-384" => Some(session_fixation_app()),
        "CWE-328" => Some(broken_crypto_app()),
        "CWE-362" => Some(race_condition_app()),
        "CWE-778" => Some(insufficient_logging_app()),
        "CWE-209" => Some(error_info_leak_app()),
        "CWE-400" => Some(resource_exhaustion_app()),
        _ => None,
    }
}

/// CWEs supported by this extension module.
pub fn supported_ext2_app_cwes() -> Vec<&'static str> {
    vec![
        "CWE-307", "CWE-384", "CWE-328", "CWE-362", "CWE-778", "CWE-209", "CWE-400",
    ]
}

fn brute_force_app() -> VulnApp {
    let mut app = VulnApp::new(
        "CWE-307",
        "bruteforce-demo",
        "No rate limiting on login endpoint",
    );
    app.add_function(
        "login",
        r#"const { app } = require('@azure/functions');

const users = { admin: 'P@ssw0rd!', user1: 'letmein' };

app.http('login', {
    methods: ['POST'],
    authLevel: 'anonymous',
    handler: async (request, context) => {
        const { username, password } = await request.json();
        // VULNERABLE: no rate limiting, no account lockout, no CAPTCHA
        if (users[username] && users[username] === password) {
            return { jsonBody: { success: true, token: 'fake-jwt-token' } };
        }
        return { status: 401, jsonBody: { success: false, error: 'Invalid credentials' } };
    }
});
"#,
    );
    app
}

fn session_fixation_app() -> VulnApp {
    let mut app = VulnApp::new(
        "CWE-384",
        "sessfixation-demo",
        "Accepts client-supplied session ID",
    );
    app.add_function(
        "auth",
        r#"const { app } = require('@azure/functions');

app.http('auth', {
    methods: ['POST'],
    authLevel: 'anonymous',
    handler: async (request, context) => {
        const body = await request.json();
        // VULNERABLE: accepts session ID from client instead of generating a new one
        const sessionId = body.sessionId || 'default-session';
        return {
            jsonBody: { authenticated: true, user: body.username },
            headers: { 'Set-Cookie': `sid=${sessionId}; Path=/; HttpOnly` }
        };
    }
});
"#,
    );
    app
}

fn broken_crypto_app() -> VulnApp {
    let mut app = VulnApp::new(
        "CWE-328",
        "brokenhash-demo",
        "MD5/SHA1 for password hashing",
    );
    app.add_function(
        "register",
        r#"const { app } = require('@azure/functions');
const crypto = require('crypto');

app.http('register', {
    methods: ['POST'],
    authLevel: 'anonymous',
    handler: async (request, context) => {
        const { username, password } = await request.json();
        // VULNERABLE: MD5 is broken for password hashing — no salt, fast to brute-force
        const hash = crypto.createHash('md5').update(password).digest('hex');
        return { jsonBody: { username, passwordHash: hash, algorithm: 'md5' } };
    }
});
"#,
    );
    app
}

fn race_condition_app() -> VulnApp {
    let mut app = VulnApp::new(
        "CWE-362",
        "race-demo",
        "TOCTOU race condition on balance update",
    );
    app.add_function(
        "withdraw",
        r#"const { app } = require('@azure/functions');

let balance = 1000;

app.http('withdraw', {
    methods: ['POST'],
    authLevel: 'anonymous',
    handler: async (request, context) => {
        const { amount } = await request.json();
        // VULNERABLE: check-then-act with no locking — concurrent requests can overdraw
        if (amount > balance) {
            return { status: 400, jsonBody: { error: 'Insufficient funds', balance } };
        }
        // Simulate processing delay that widens the race window
        await new Promise(resolve => setTimeout(resolve, 100));
        balance -= amount;
        return { jsonBody: { withdrawn: amount, remaining: balance } };
    }
});
"#,
    );
    app
}

fn insufficient_logging_app() -> VulnApp {
    let mut app = VulnApp::new(
        "CWE-778",
        "nolog-demo",
        "No audit logging on sensitive actions",
    );
    app.add_function(
        "admin",
        r#"const { app } = require('@azure/functions');

app.http('admin', {
    methods: ['POST'],
    authLevel: 'anonymous',
    handler: async (request, context) => {
        const body = await request.json();
        const { action, target } = body;
        // VULNERABLE: sensitive admin actions with no audit logging whatsoever
        // No context.log(), no event tracking, no audit trail
        if (action === 'delete_user') {
            return { jsonBody: { deleted: target, success: true } };
        }
        if (action === 'change_role') {
            return { jsonBody: { user: target, newRole: body.role, success: true } };
        }
        return { status: 400, jsonBody: { error: 'Unknown action' } };
    }
});
"#,
    );
    app
}

fn error_info_leak_app() -> VulnApp {
    let mut app = VulnApp::new(
        "CWE-209",
        "errorleak-demo",
        "Stack trace leaked in error responses",
    );
    app.add_function(
        "query",
        r#"const { app } = require('@azure/functions');
const Database = require('better-sqlite3');

app.http('query', {
    methods: ['GET'],
    authLevel: 'anonymous',
    handler: async (request, context) => {
        const table = request.query.get('table') || 'users';
        try {
            const db = new Database(':memory:');
            const rows = db.prepare(`SELECT * FROM ${table}`).all();
            return { jsonBody: rows };
        } catch (e) {
            // VULNERABLE: full stack trace and internal details sent to client
            return {
                status: 500,
                jsonBody: {
                    error: e.message,
                    stack: e.stack,
                    db_path: '/home/site/data/app.db',
                    node_env: process.env.NODE_ENV
                }
            };
        }
    }
});
"#,
    );
    app
}

fn resource_exhaustion_app() -> VulnApp {
    let mut app = VulnApp::new(
        "CWE-400",
        "rexhaust-demo",
        "No request size limit — ReDoS and payload bomb",
    );
    app.add_function(
        "validate",
        r#"const { app } = require('@azure/functions');

app.http('validate', {
    methods: ['POST'],
    authLevel: 'anonymous',
    handler: async (request, context) => {
        const body = await request.text();
        // VULNERABLE: no size limit on body + catastrophic backtracking regex (ReDoS)
        const emailRegex = /^([a-zA-Z0-9]+\.?)+@([a-zA-Z0-9]+\.?)+$/;
        const match = emailRegex.test(body);
        return { jsonBody: { input: body.substring(0, 100), valid: match } };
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
    fn test_ext2_all_supported_cwes_produce_apps() {
        for cwe in supported_ext2_app_cwes() {
            let app = vuln_app_ext2_for_cwe(cwe);
            assert!(app.is_some(), "Missing app for {cwe}");
            let app = app.unwrap();
            assert!(app.files.contains_key("host.json"));
            assert!(app.files.contains_key("package.json"));
        }
    }

    #[test]
    fn test_ext2_unsupported_returns_none() {
        assert!(vuln_app_ext2_for_cwe("CWE-999").is_none());
    }

    #[test]
    fn test_race_condition_content() {
        let app = race_condition_app();
        assert_eq!(app.cwe_id, "CWE-362");
        assert!(app.files["src/functions/withdraw.js"].contains("balance"));
    }

    #[test]
    fn test_broken_crypto_uses_md5() {
        let app = broken_crypto_app();
        assert!(app.files["src/functions/register.js"].contains("md5"));
    }
}
