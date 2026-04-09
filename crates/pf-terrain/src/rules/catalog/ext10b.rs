use pf_types::resource::AzureResourceType::{self, FunctionApp, WebApp};
use serde_json::{Value, json};

use super::super::{TerrainRule, mc, res, rg};

/// Helper: build a single-resource terrain rule.
#[allow(clippy::too_many_arguments)]
fn rule(
    cwe: &str,
    desc: &str,
    rt: AzureResourceType,
    name: &str,
    mn: &str,
    md: &str,
    setting: &str,
    vuln: Value,
    secure: Value,
    misconfig: &str,
) -> TerrainRule {
    let dep = format!("rg-{}", &cwe[4..]);
    TerrainRule {
        cwe_id: cwe.into(),
        description: desc.into(),
        resources: vec![
            rg(cwe),
            res(
                rt,
                name,
                &[&dep],
                vec![],
                vec![mc(mn, md, setting, vuln, secure, cwe)],
            ),
        ],
        misconfig_descriptions: vec![misconfig.into()],
    }
}

pub(crate) fn rule_for_cwe(cwe_id: &str) -> Option<TerrainRule> {
    match cwe_id {
        // A05: Injection
        "CWE-75" => Some(cwe_75()),
        "CWE-83" => Some(cwe_83()),
        "CWE-87" => Some(cwe_87()),
        "CWE-88" => Some(cwe_88()),
        "CWE-91" => Some(cwe_91()),
        "CWE-93" => Some(cwe_93()),
        "CWE-95" => Some(cwe_95()),
        "CWE-96" => Some(cwe_96()),
        "CWE-97" => Some(cwe_97()),
        "CWE-98" => Some(cwe_98()),
        "CWE-99" => Some(cwe_99()),
        "CWE-100" => Some(cwe_100()),
        "CWE-113" => Some(cwe_113()),
        "CWE-116" => Some(cwe_116()),
        "CWE-138" => Some(cwe_138()),
        "CWE-184" => Some(cwe_184()),
        "CWE-471" => Some(cwe_471()),
        "CWE-564" => Some(cwe_564()),
        "CWE-644" => Some(cwe_644()),
        "CWE-652" => Some(cwe_652()),
        "CWE-917" => Some(cwe_917()),
        _ => None,
    }
}

// --- A05: Injection ---

fn cwe_75() -> TerrainRule {
    rule(
        "CWE-75",
        "WebApp without input sanitization",
        WebApp,
        "app-cwe75",
        "no_sanitization",
        "Input not sanitized for special elements",
        "input.sanitization",
        json!("none"),
        json!("strict"),
        "WebApp fails to sanitize special elements in input",
    )
}
fn cwe_83() -> TerrainRule {
    rule(
        "CWE-83",
        "WebApp with script injection via HTML attributes",
        WebApp,
        "app-cwe83",
        "attr_injection",
        "Script injection via HTML attributes",
        "output.attribute_encoding",
        json!("none"),
        json!("html_encode"),
        "WebApp allows script injection in HTML attributes",
    )
}
fn cwe_87() -> TerrainRule {
    rule(
        "CWE-87",
        "WebApp vulnerable to alternate XSS syntax",
        WebApp,
        "app-cwe87",
        "alt_xss",
        "Alternate XSS syntax bypasses filters",
        "xss.filter_mode",
        json!("basic"),
        json!("comprehensive"),
        "WebApp XSS filters miss alternate syntax variants",
    )
}
fn cwe_88() -> TerrainRule {
    rule(
        "CWE-88",
        "FunctionApp with argument delimiter injection",
        FunctionApp,
        "func-cwe88",
        "arg_injection",
        "Unfiltered argument delimiters in commands",
        "command.arg_validation",
        json!("none"),
        json!("strict"),
        "FunctionApp allows argument delimiter injection",
    )
}
fn cwe_91() -> TerrainRule {
    rule(
        "CWE-91",
        "WebApp processing XML without validation",
        WebApp,
        "app-cwe91",
        "xml_injection",
        "XML input processed without validation",
        "xml.input_validation",
        json!("none"),
        json!("schema_validated"),
        "WebApp processes unvalidated XML input",
    )
}
fn cwe_93() -> TerrainRule {
    rule(
        "CWE-93",
        "WebApp with CRLF injection in headers",
        WebApp,
        "app-cwe93",
        "crlf_injection",
        "CRLF sequences not filtered from input",
        "header.crlf_filter",
        json!("disabled"),
        json!("enabled"),
        "WebApp allows CRLF injection in headers",
    )
}
fn cwe_95() -> TerrainRule {
    rule(
        "CWE-95",
        "FunctionApp with dynamic code execution",
        FunctionApp,
        "func-cwe95",
        "eval_exec",
        "Dynamic code execution from user input",
        "code.eval_enabled",
        json!(true),
        json!(false),
        "FunctionApp executes dynamically evaluated user input",
    )
}
fn cwe_96() -> TerrainRule {
    rule(
        "CWE-96",
        "WebApp with server-side includes enabled",
        WebApp,
        "app-cwe96",
        "ssi_enabled",
        "Server-side includes process untrusted input",
        "ssi.processing",
        json!("enabled"),
        json!("disabled"),
        "WebApp server-side includes process untrusted data",
    )
}
fn cwe_97() -> TerrainRule {
    rule(
        "CWE-97",
        "WebApp with SSI directive injection",
        WebApp,
        "app-cwe97",
        "ssi_injection",
        "SSI directives injectable via user input",
        "ssi.input_filter",
        json!("none"),
        json!("strict"),
        "WebApp allows SSI directive injection via input",
    )
}
fn cwe_98() -> TerrainRule {
    rule(
        "CWE-98",
        "FunctionApp with user-controlled file include",
        FunctionApp,
        "func-cwe98",
        "file_include",
        "File inclusion path from user input",
        "include.path_validation",
        json!("none"),
        json!("allowlist"),
        "FunctionApp includes files from user-controlled path",
    )
}
fn cwe_99() -> TerrainRule {
    rule(
        "CWE-99",
        "WebApp with resource identifier injection",
        WebApp,
        "app-cwe99",
        "resource_id_injection",
        "Resource identifiers from unvalidated input",
        "resource.id_validation",
        json!("none"),
        json!("strict"),
        "WebApp uses unvalidated resource identifiers from input",
    )
}
fn cwe_100() -> TerrainRule {
    rule(
        "CWE-100",
        "WebApp with general input validation gap",
        WebApp,
        "app-cwe100",
        "input_validation_gap",
        "General input validation missing",
        "input.validation",
        json!("none"),
        json!("comprehensive"),
        "WebApp lacks comprehensive input validation",
    )
}
fn cwe_113() -> TerrainRule {
    rule(
        "CWE-113",
        "WebApp with HTTP response splitting via CRLF",
        WebApp,
        "app-cwe113",
        "http_response_splitting",
        "CRLF in HTTP response headers",
        "response.header_filter",
        json!("none"),
        json!("crlf_stripped"),
        "WebApp allows CRLF injection in HTTP response headers",
    )
}
fn cwe_116() -> TerrainRule {
    rule(
        "CWE-116",
        "WebApp without proper output encoding",
        WebApp,
        "app-cwe116",
        "no_output_encoding",
        "Output not properly encoded or escaped",
        "output.encoding",
        json!("none"),
        json!("context_aware"),
        "WebApp outputs data without proper encoding",
    )
}
fn cwe_138() -> TerrainRule {
    rule(
        "CWE-138",
        "FunctionApp without special character handling",
        FunctionApp,
        "func-cwe138",
        "special_char_passthrough",
        "Special characters not filtered",
        "input.special_char_filter",
        json!("none"),
        json!("sanitized"),
        "FunctionApp passes special characters through unfiltered",
    )
}
fn cwe_184() -> TerrainRule {
    rule(
        "CWE-184",
        "WebApp with incomplete input denylist",
        WebApp,
        "app-cwe184",
        "incomplete_denylist",
        "Input denylist coverage is incomplete",
        "input.denylist_coverage",
        json!("partial"),
        json!("comprehensive"),
        "WebApp input denylist misses disallowed patterns",
    )
}
fn cwe_471() -> TerrainRule {
    rule(
        "CWE-471",
        "FunctionApp with mutable assumed-immutable config",
        FunctionApp,
        "func-cwe471",
        "mutable_config",
        "Config data modifiable at runtime",
        "config.immutability",
        json!("mutable"),
        json!("immutable"),
        "FunctionApp config modifiable when assumed immutable",
    )
}
fn cwe_564() -> TerrainRule {
    rule(
        "CWE-564",
        "WebApp with ORM injection vulnerability",
        WebApp,
        "app-cwe564",
        "orm_injection",
        "ORM queries built from unsanitized input",
        "orm.query_mode",
        json!("string_concat"),
        json!("parameterized"),
        "WebApp constructs ORM queries from unsanitized input",
    )
}
fn cwe_644() -> TerrainRule {
    rule(
        "CWE-644",
        "WebApp with scripting syntax in HTTP headers",
        WebApp,
        "app-cwe644",
        "header_xss",
        "Scripting syntax in HTTP response headers",
        "response.header_encoding",
        json!("none"),
        json!("escaped"),
        "WebApp allows scripting syntax in HTTP response headers",
    )
}
fn cwe_652() -> TerrainRule {
    rule(
        "CWE-652",
        "WebApp with XQuery injection vulnerability",
        WebApp,
        "app-cwe652",
        "xquery_injection",
        "XQuery built from unsanitized input",
        "xquery.input_mode",
        json!("string_concat"),
        json!("parameterized"),
        "WebApp constructs XQuery from unsanitized input",
    )
}
fn cwe_917() -> TerrainRule {
    rule(
        "CWE-917",
        "WebApp with server-side template injection",
        WebApp,
        "app-cwe917",
        "ssti",
        "User input rendered in server-side templates",
        "template.input_mode",
        json!("raw"),
        json!("sandboxed"),
        "WebApp allows server-side template injection via input",
    )
}
