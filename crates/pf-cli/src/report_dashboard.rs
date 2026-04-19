//! Interactive SARIF dashboard generator.
//!
//! Produces a self-contained HTML file with:
//! - Severity summary cards
//! - Severity distribution chart (Chart.js via CDN)
//! - Filterable findings table with CWE drill-down
//! - Resource heatmap (findings-per-resource bar chart)
//!
//! All data is injected as a JSON blob; the JS is vanilla + Chart.js.

use pf_investigate::report_formats::{SarifLog, SarifResult, SarifRun};
use serde::Serialize;
use std::collections::BTreeMap;

/// Chart.js 4.4.7 UMD bundle, inlined so the dashboard is fully self-contained.
const CHART_JS: &str = include_str!("assets/chart.umd.min.js");

/// Flatten a SARIF log into the dashboard view model and render HTML.
pub fn render(log: &SarifLog) -> String {
    let vm = build_view_model(log);
    let data_json = serde_json::to_string(&vm).unwrap_or_else(|_| "{}".into());
    // Escape </script in JSON to prevent premature closing of the <script> tag.
    let safe_json = data_json.replace("</", "<\\/");
    format!(
        "{HTML_PREFIX}{chart_js}{HTML_MIDDLE}{safe_json}{HTML_SUFFIX}",
        HTML_PREFIX = HTML_PREFIX,
        chart_js = CHART_JS,
        HTML_MIDDLE = HTML_MIDDLE,
        safe_json = safe_json,
        HTML_SUFFIX = HTML_SUFFIX,
    )
}

// ---------------------------------------------------------------------------
// View model — serialised into the HTML as JSON for client-side rendering
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
struct DashboardData {
    tool_name: String,
    tool_version: String,
    total: usize,
    by_level: BTreeMap<String, usize>,
    findings: Vec<FindingRow>,
    by_cwe: BTreeMap<String, usize>,
    by_resource: BTreeMap<String, usize>,
    rules: BTreeMap<String, RuleMeta>,
}

#[derive(Debug, Clone, Serialize)]
struct FindingRow {
    rule_id: String,
    level: String,
    message: String,
    uri: String,
    severity: String,
    resource_type: String,
    remediation: String,
}

#[derive(Debug, Clone, Serialize)]
struct RuleMeta {
    name: String,
    description: String,
    help_uri: String,
    security_severity: String,
    tags: Vec<String>,
}

fn build_view_model(log: &SarifLog) -> DashboardData {
    let run: Option<&SarifRun> = log.runs.first();
    let (tool_name, tool_version) = run
        .map(|r| (r.tool.driver.name.clone(), r.tool.driver.version.clone()))
        .unwrap_or_else(|| ("unknown".into(), "0.0.0".into()));

    let results: Vec<&SarifResult> = log.runs.iter().flat_map(|r| &r.results).collect();
    let total = results.len();

    let mut by_level: BTreeMap<String, usize> = BTreeMap::new();
    let mut by_cwe: BTreeMap<String, usize> = BTreeMap::new();
    let mut by_resource: BTreeMap<String, usize> = BTreeMap::new();
    let mut findings = Vec::with_capacity(total);

    for r in &results {
        *by_level.entry(r.level.clone()).or_insert(0) += 1;
        *by_cwe.entry(r.rule_id.clone()).or_insert(0) += 1;
        let uri = r
            .locations
            .first()
            .map(|l| l.physical_location.artifact_location.uri.clone())
            .unwrap_or_default();
        if !uri.is_empty() {
            *by_resource.entry(uri.clone()).or_insert(0) += 1;
        }
        let (severity, resource_type, remediation) = r
            .properties
            .as_ref()
            .map(|p| {
                (
                    p.severity.clone(),
                    p.resource_type.clone().unwrap_or_default(),
                    p.remediation.clone().unwrap_or_default(),
                )
            })
            .unwrap_or_default();
        findings.push(FindingRow {
            rule_id: r.rule_id.clone(),
            level: r.level.clone(),
            message: r.message.text.clone(),
            uri,
            severity,
            resource_type,
            remediation,
        });
    }

    let mut rules: BTreeMap<String, RuleMeta> = BTreeMap::new();
    for run in &log.runs {
        for rule in &run.tool.driver.rules {
            rules.entry(rule.id.clone()).or_insert_with(|| RuleMeta {
                name: rule.name.clone(),
                description: rule
                    .full_description
                    .as_ref()
                    .map(|d| d.text.clone())
                    .unwrap_or_default(),
                help_uri: rule.help_uri.clone().unwrap_or_default(),
                security_severity: rule
                    .properties
                    .as_ref()
                    .and_then(|p| p.security_severity.clone())
                    .unwrap_or_default(),
                tags: rule
                    .properties
                    .as_ref()
                    .map(|p| p.tags.clone())
                    .unwrap_or_default(),
            });
        }
    }

    DashboardData {
        tool_name,
        tool_version,
        total,
        by_level,
        findings,
        by_cwe,
        by_resource,
        rules,
    }
}

// ---------------------------------------------------------------------------
// HTML template — split into prefix (before JSON) and suffix (after JSON)
// ---------------------------------------------------------------------------

const HTML_PREFIX: &str = r##"<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Powderfinger SARIF Dashboard</title>
<script>"##;

/// Separates the inlined Chart.js from the rest of the head/body.
const HTML_MIDDLE: &str = r##"</script>
<style>
:root{color-scheme:light dark;--bg:#fff;--fg:#111;--muted:#666;--card:#f6f6f8;--border:#e2e2e8;
--err:#b3123b;--warn:#d86d00;--note:#2a7a2a;--link:#2563eb}
@media(prefers-color-scheme:dark){:root{--bg:#0f1115;--fg:#e8e8ea;--muted:#9aa0a6;--card:#161922;--border:#262a36;
--err:#ff5577;--warn:#ffa15a;--note:#8fd98f;--link:#7aa7ff}}
*{box-sizing:border-box}body{margin:0;font:14px/1.5 system-ui,sans-serif;background:var(--bg);color:var(--fg)}
main{max-width:1200px;margin:0 auto;padding:24px}h1{margin-top:0}h2{border-bottom:1px solid var(--border);padding-bottom:4px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:12px;margin-bottom:24px}
.card{background:var(--card);border:1px solid var(--border);padding:14px;border-radius:8px}
.card .label{color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.5px}
.card .val{font-size:28px;font-weight:700}
.card.error .val{color:var(--err)}.card.warning .val{color:var(--warn)}.card.note .val{color:var(--note)}
.charts{display:grid;grid-template-columns:1fr 1fr;gap:24px;margin-bottom:24px}
.charts canvas{max-height:280px}
@media(max-width:768px){.charts{grid-template-columns:1fr}}
.toolbar{display:flex;gap:12px;margin-bottom:12px;flex-wrap:wrap}
.toolbar input,.toolbar select{padding:6px 10px;border:1px solid var(--border);border-radius:6px;background:var(--card);color:var(--fg);font-size:13px}
.toolbar input{flex:1;min-width:200px}
table{width:100%;border-collapse:collapse;font-size:13px}
th,td{text-align:left;padding:6px 8px;border-bottom:1px solid var(--border);vertical-align:top}
th{background:var(--card);font-weight:600;position:sticky;top:0;cursor:pointer}
th:hover{background:var(--border)}
.badge{display:inline-block;padding:1px 6px;border-radius:4px;font-size:11px;font-weight:600;text-transform:uppercase}
.badge.error{background:var(--err);color:#fff}.badge.warning{background:var(--warn);color:#fff}.badge.note{background:var(--note);color:#fff}
td.cwe{font-family:monospace}td.cwe a{color:var(--link);text-decoration:none}td.cwe a:hover{text-decoration:underline}
.detail{background:var(--card);border:1px solid var(--border);border-radius:8px;padding:16px;margin:24px 0;display:none}
.detail h3{margin-top:0}.detail .close{float:right;cursor:pointer;font-size:18px;color:var(--muted)}
.empty{color:var(--muted);text-align:center;padding:32px}
</style>
</head><body><main>
<h1>Powderfinger SARIF Dashboard</h1>
<script>const DATA="##;

const HTML_SUFFIX: &str = r##";
const D=typeof DATA==='string'?JSON.parse(DATA):DATA;

// --- Summary cards ---
(function(){
const c=document.createElement('div');c.className='cards';
const levels=[['Total',D.total,''],['Error',D.by_level.error||0,'error'],['Warning',D.by_level.warning||0,'warning'],['Note',D.by_level.note||0,'note']];
levels.forEach(([l,v,cls])=>{c.innerHTML+=`<div class="card ${cls}"><div class="label">${l}</div><div class="val">${v}</div></div>`;});
document.querySelector('main').appendChild(c);
})();

// --- Charts ---
(function(){
const sec=document.createElement('div');sec.className='charts';
sec.innerHTML='<div><canvas id="sevChart"></canvas></div><div><canvas id="resChart"></canvas></div>';
document.querySelector('main').appendChild(sec);

const sevLabels=Object.keys(D.by_level);const sevData=Object.values(D.by_level);
const colorMap={error:'#b3123b',warning:'#d86d00',note:'#2a7a2a'};
new Chart(document.getElementById('sevChart'),{type:'doughnut',data:{labels:sevLabels,datasets:[{data:sevData,backgroundColor:sevLabels.map(l=>colorMap[l]||'#888')}]},options:{responsive:true,plugins:{title:{display:true,text:'Severity Distribution'},legend:{position:'bottom'}}}});

const resLabels=Object.keys(D.by_resource).slice(0,15);const resData=resLabels.map(k=>D.by_resource[k]);
new Chart(document.getElementById('resChart'),{type:'bar',data:{labels:resLabels.map(l=>l.length>30?l.slice(0,28)+'…':l),datasets:[{label:'Findings',data:resData,backgroundColor:'#2563eb'}]},options:{indexAxis:'y',responsive:true,plugins:{title:{display:true,text:'Resource Heatmap (top 15)'},legend:{display:false}},scales:{x:{beginAtZero:true,ticks:{stepSize:1}}}}});
})();

// --- CWE drill-down detail panel ---
(function(){
const detail=document.createElement('div');detail.className='detail';detail.id='cweDetail';
detail.innerHTML='<span class="close" onclick="this.parentElement.style.display=\'none\'">&times;</span><h3 id="cweTitle"></h3><p id="cweDesc"></p><p id="cweLink"></p><p id="cweTags"></p>';
document.querySelector('main').appendChild(detail);
})();
window.showCwe=function(id){
const r=D.rules[id];const panel=document.getElementById('cweDetail');
if(!r){panel.style.display='none';return;}
document.getElementById('cweTitle').textContent=id+': '+r.name;
document.getElementById('cweDesc').textContent=r.description||'No description available.';
const lnk=document.getElementById('cweLink');lnk.textContent='';if(r.help_uri){const a=document.createElement('a');a.href=r.help_uri;a.target='_blank';a.rel='noopener';a.textContent='View on cwe.mitre.org';lnk.appendChild(a);}
document.getElementById('cweTags').textContent=r.tags.length?'Tags: '+r.tags.join(', '):'';
panel.style.display='block';panel.scrollIntoView({behavior:'smooth',block:'nearest'});
};

// --- Filterable findings table ---
(function(){
const h2=document.createElement('h2');h2.textContent='Findings';document.querySelector('main').appendChild(h2);
if(!D.findings.length){const p=document.createElement('p');p.className='empty';p.textContent='No findings in this SARIF file.';document.querySelector('main').appendChild(p);return;}
const bar=document.createElement('div');bar.className='toolbar';
bar.innerHTML='<input id="search" placeholder="Filter by keyword…"><select id="levelFilter"><option value="">All levels</option><option value="error">Error</option><option value="warning">Warning</option><option value="note">Note</option></select><select id="cweFilter"><option value="">All CWEs</option></select>';
document.querySelector('main').appendChild(bar);
const cweSel=document.getElementById('cweFilter');Object.keys(D.by_cwe).forEach(c=>{const o=document.createElement('option');o.value=c;o.textContent=c+' ('+D.by_cwe[c]+')';cweSel.appendChild(o);});

const tbl=document.createElement('table');tbl.id='ftable';
tbl.innerHTML='<thead><tr><th data-col="level">Level</th><th data-col="rule_id">CWE</th><th data-col="message">Message</th><th data-col="uri">Resource</th><th data-col="resource_type">Type</th><th data-col="remediation">Remediation</th></tr></thead><tbody></tbody>';
document.querySelector('main').appendChild(tbl);
const tbody=tbl.querySelector('tbody');

function renderRows(rows){
tbody.innerHTML='';
rows.forEach(f=>{
const tr=document.createElement('tr');
tr.innerHTML=`<td><span class="badge ${esc(f.level)}">${esc(f.level)}</span></td><td class="cwe"><a href="#" data-cwe="${esc(f.rule_id)}">${esc(f.rule_id)}</a></td><td>${esc(f.message)}</td><td><code>${esc(f.uri)}</code></td><td>${esc(f.resource_type)}</td><td>${esc(f.remediation)}</td>`;
tbody.appendChild(tr);
});
}

function esc(s){return s?s.replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;'):'';}

function applyFilters(){
const q=document.getElementById('search').value.toLowerCase();
const lv=document.getElementById('levelFilter').value;
const cw=document.getElementById('cweFilter').value;
const filtered=D.findings.filter(f=>{
if(lv&&f.level!==lv)return false;
if(cw&&f.rule_id!==cw)return false;
if(q){const hay=(f.rule_id+' '+f.message+' '+f.uri+' '+f.resource_type+' '+f.remediation).toLowerCase();if(!hay.includes(q))return false;}
return true;
});
renderRows(filtered);
}

document.getElementById('search').addEventListener('input',applyFilters);
document.getElementById('levelFilter').addEventListener('change',applyFilters);
document.getElementById('cweFilter').addEventListener('change',applyFilters);

// sortable headers
let sortCol='',sortAsc=true;
tbl.querySelectorAll('th').forEach(th=>{
th.addEventListener('click',()=>{
const col=th.dataset.col;if(sortCol===col){sortAsc=!sortAsc;}else{sortCol=col;sortAsc=true;}
D.findings.sort((a,b)=>{const va=a[col]||'',vb=b[col]||'';return sortAsc?va.localeCompare(vb):vb.localeCompare(va);});
applyFilters();
});
});

renderRows(D.findings);

// CWE link delegation — use data-cwe attribute instead of inline onclick
tbl.addEventListener('click',function(e){const a=e.target.closest('a[data-cwe]');if(a){e.preventDefault();showCwe(a.dataset.cwe);}});
})();
</script></main></body></html>"##;

#[cfg(test)]
#[path = "report_dashboard_tests.rs"]
mod tests;
