//! HTML report renderer — split from `report_formats.rs` to keep both files
//! under the 400 LOC module budget.
//!
//! Produces a standalone, dark-mode-ready HTML report from a `&[Finding]`.
//! Adds a top-level **Findings** table with an `ATT&CK` column whose technique
//! IDs link to <https://attack.mitre.org/techniques/>.

use crate::attack::{AttackInfo, attack_for_cwe, technique_url};
use pf_agent::context::Finding;
use pf_types::weakness::Severity;
use std::collections::BTreeMap;

/// Build a standalone, dark-mode-ready HTML report for the findings.
pub fn to_html(findings: &[Finding]) -> String {
    let total = findings.len();
    let mut by_sev: BTreeMap<&'static str, usize> = BTreeMap::new();
    for f in findings {
        *by_sev.entry(severity_key(&f.severity)).or_insert(0) += 1;
    }
    let stat = |k: &str| by_sev.get(k).copied().unwrap_or(0);

    let mut grouped: BTreeMap<String, Vec<&Finding>> = BTreeMap::new();
    for f in findings {
        grouped.entry(f.resource_id.clone()).or_default().push(f);
    }

    let mut out = String::with_capacity(2048 + total * 320);
    out.push_str("<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">");
    out.push_str("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">");
    out.push_str("<title>Powderfinger Investigation Report</title>");
    out.push_str(HTML_STYLE);
    out.push_str("</head><body><main>");
    out.push_str("<h1>Powderfinger Investigation Report</h1>");
    render_summary(&mut out, total, &stat);
    render_findings_table(&mut out, findings);
    render_grouped(&mut out, &grouped);
    out.push_str("</main></body></html>");
    out
}

fn render_summary(out: &mut String, total: usize, stat: &dyn Fn(&str) -> usize) {
    out.push_str("<section class=\"summary\"><h2>Summary</h2><ul class=\"stats\">");
    out.push_str(&format!(
        "<li><span>Total</span><strong>{total}</strong></li>"
    ));
    for (cls, label) in [
        ("critical", "Critical"),
        ("high", "High"),
        ("medium", "Medium"),
        ("low", "Low"),
    ] {
        out.push_str(&format!(
            "<li class=\"sev-{cls}\"><span>{label}</span><strong>{}</strong></li>",
            stat(cls)
        ));
    }
    out.push_str("</ul></section>");
}

fn render_findings_table(out: &mut String, findings: &[Finding]) {
    out.push_str("<section><h2>Findings</h2>");
    if findings.is_empty() {
        out.push_str("<p class=\"empty\">No findings.</p></section>");
        return;
    }
    out.push_str("<table class=\"findings-table\"><thead><tr>");
    out.push_str("<th>Severity</th><th>CWE</th><th>Title</th><th>Resource</th><th>ATT&amp;CK</th>");
    out.push_str("</tr></thead><tbody>");
    for f in findings {
        let sev = severity_key(&f.severity);
        let attack = if f.attack_techniques.is_empty() {
            attack_for_cwe(&f.cwe_id)
        } else {
            AttackInfo::from_techniques(&f.attack_techniques)
        };
        out.push_str(&format!("<tr class=\"sev-{sev}\">"));
        out.push_str(&format!(
            "<td><span class=\"badge sev-{sev}\">{}</span></td>",
            escape_html(&format!("{:?}", f.severity))
        ));
        out.push_str(&format!(
            "<td class=\"cwe\">{}</td>",
            escape_html(&f.cwe_id)
        ));
        out.push_str(&format!("<td>{}</td>", escape_html(&f.title)));
        out.push_str(&format!(
            "<td><code>{}</code></td>",
            escape_html(&f.resource_id)
        ));
        out.push_str("<td class=\"attack\">");
        out.push_str(&render_attack_cell(&attack));
        out.push_str("</td></tr>");
    }
    out.push_str("</tbody></table></section>");
}

fn render_attack_cell(a: &AttackInfo) -> String {
    if a.techniques.is_empty() {
        return "<span class=\"muted\">—</span>".to_string();
    }
    let mut s = String::with_capacity(a.techniques.len() * 64);
    for (i, t) in a.techniques.iter().enumerate() {
        if i > 0 {
            s.push(' ');
        }
        s.push_str(&format!(
            "<a class=\"attack-tid\" href=\"{}\" target=\"_blank\" rel=\"noopener\">{}</a>",
            escape_html(&technique_url(t)),
            escape_html(t),
        ));
    }
    if !a.tactics.is_empty() {
        s.push_str("<div class=\"tactics\">");
        s.push_str(&escape_html(&a.tactics.join(", ")));
        s.push_str("</div>");
    }
    s
}

fn render_grouped(out: &mut String, grouped: &BTreeMap<String, Vec<&Finding>>) {
    out.push_str("<section><h2>Findings by Resource</h2>");
    if grouped.is_empty() {
        out.push_str("<p class=\"empty\">No findings.</p></section>");
        return;
    }
    for (resource_id, items) in grouped {
        out.push_str("<details class=\"resource\"><summary><code>");
        out.push_str(&escape_html(resource_id));
        out.push_str(&format!(
            "</code> <span class=\"count\">{}</span></summary>",
            items.len()
        ));
        out.push_str("<ul class=\"findings\">");
        for f in items {
            render_finding_item(out, f);
        }
        out.push_str("</ul></details>");
    }
    out.push_str("</section>");
}

fn render_finding_item(out: &mut String, f: &Finding) {
    let sev = severity_key(&f.severity);
    out.push_str(&format!("<li class=\"sev-{sev}\">"));
    out.push_str(&format!(
        "<div class=\"hdr\"><span class=\"badge sev-{sev}\">{}</span> <strong>{}</strong> <span class=\"cwe\">{}</span></div>",
        escape_html(&format!("{:?}", f.severity)),
        escape_html(&f.title),
        escape_html(&f.cwe_id),
    ));
    out.push_str(&format!(
        "<p class=\"desc\">{}</p>",
        escape_html(&f.description)
    ));
    let attack = if f.attack_techniques.is_empty() {
        attack_for_cwe(&f.cwe_id)
    } else {
        AttackInfo::from_techniques(&f.attack_techniques)
    };
    if !attack.is_empty() {
        out.push_str("<p class=\"attack-line\"><em>ATT&amp;CK:</em> ");
        out.push_str(&render_attack_cell(&attack));
        out.push_str("</p>");
    }
    if let Some(rem) = &f.remediation {
        out.push_str(&format!(
            "<p class=\"rem\"><em>Remediation:</em> {}</p>",
            escape_html(rem)
        ));
    }
    out.push_str("</li>");
}

fn severity_key(s: &Severity) -> &'static str {
    match s {
        Severity::Critical => "critical",
        Severity::High => "high",
        Severity::Medium => "medium",
        Severity::Low => "low",
    }
}

fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

const HTML_STYLE: &str = "<style>
:root { color-scheme: light dark; --bg:#fff; --fg:#111; --muted:#666; --card:#f6f6f8; --border:#e2e2e8;
  --crit:#b3123b; --high:#d86d00; --med:#b59400; --low:#2a7a2a; --link:#2563eb; }
@media (prefers-color-scheme: dark) { :root { --bg:#0f1115; --fg:#e8e8ea; --muted:#9aa0a6; --card:#161922; --border:#262a36;
  --crit:#ff5577; --high:#ffa15a; --med:#ffd45a; --low:#8fd98f; --link:#7aa7ff; } }
* { box-sizing: border-box; } body { margin:0; font:15px/1.5 system-ui,sans-serif; background:var(--bg); color:var(--fg); }
main { max-width: 1100px; margin: 0 auto; padding: 24px; } h1 { margin-top: 0; } h2 { border-bottom:1px solid var(--border); padding-bottom:4px; }
.stats { list-style:none; padding:0; margin:0; display:grid; grid-template-columns:repeat(auto-fit,minmax(120px,1fr)); gap:12px; }
.stats li { background:var(--card); border:1px solid var(--border); padding:12px; border-radius:8px; display:flex; flex-direction:column; }
.stats span { color:var(--muted); font-size:12px; text-transform:uppercase; letter-spacing:.5px; }
.stats strong { font-size:24px; }
.stats .sev-critical strong { color:var(--crit); } .stats .sev-high strong { color:var(--high); }
.stats .sev-medium strong { color:var(--med); } .stats .sev-low strong { color:var(--low); }
table.findings-table { width:100%; border-collapse:collapse; margin:12px 0; font-size:13px; }
table.findings-table th, table.findings-table td { text-align:left; padding:6px 8px; border-bottom:1px solid var(--border); vertical-align:top; }
table.findings-table th { background:var(--card); font-weight:600; }
table.findings-table td.cwe { font-family:monospace; color:var(--muted); }
table.findings-table td.attack { font-family:monospace; }
table.findings-table td.attack .tactics { margin-top:2px; font-family:system-ui,sans-serif; color:var(--muted); font-size:11px; }
a.attack-tid { color:var(--link); text-decoration:none; } a.attack-tid:hover { text-decoration:underline; }
.muted { color:var(--muted); }
details.resource { background:var(--card); border:1px solid var(--border); border-radius:8px; margin:12px 0; padding:8px 12px; }
details.resource summary { cursor:pointer; font-weight:500; }
details.resource summary code { color:var(--muted); font-size:13px; word-break:break-all; }
details.resource .count { float:right; background:var(--border); padding:2px 8px; border-radius:12px; font-size:12px; }
ul.findings { list-style:none; padding:0; margin:8px 0 0; }
ul.findings li { border-left:3px solid var(--border); padding:8px 12px; margin:8px 0; background:var(--bg); border-radius:4px; }
ul.findings li.sev-critical { border-left-color:var(--crit); } ul.findings li.sev-high { border-left-color:var(--high); }
ul.findings li.sev-medium { border-left-color:var(--med); } ul.findings li.sev-low { border-left-color:var(--low); }
.badge { display:inline-block; padding:1px 6px; border-radius:4px; font-size:11px; font-weight:600; text-transform:uppercase; }
.badge.sev-critical { background:var(--crit); color:#fff; } .badge.sev-high { background:var(--high); color:#fff; }
.badge.sev-medium { background:var(--med); color:#222; } .badge.sev-low { background:var(--low); color:#fff; }
.cwe { color:var(--muted); font-family:monospace; font-size:12px; }
.desc { margin:6px 0; } .rem, .attack-line { color:var(--muted); margin:4px 0 0; font-size:13px; } .empty { color:var(--muted); }
</style>";
