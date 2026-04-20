//! CLI handler for `powderfinger owasp` subcommands.

use anyhow::Result;
use pf_eval::benchmark_index;
use pf_eval::owasp;
use pf_eval::owasp_top10;
use std::io::{self, Read};
use std::process::{Command, Output, Stdio};
use std::thread;
use std::time::Duration;

use crate::OwaspAction;
use wait_timeout::ChildExt;

/// Timeout for terraform init.
const TF_INIT_TIMEOUT: Duration = Duration::from_secs(180);
/// Timeout for terraform plan/apply/destroy.
const TF_OP_TIMEOUT: Duration = Duration::from_secs(300);

pub fn run(action: OwaspAction) -> Result<()> {
    match action {
        OwaspAction::Coverage => show_coverage(),
        OwaspAction::Stats => show_stats(),
        OwaspAction::Generate { query, output_dir } => generate_template(&query, &output_dir),
        OwaspAction::List => list_categories(),
        OwaspAction::Top10 { category } => show_top10(category.as_deref()),
        OwaspAction::Deploy {
            query,
            output_dir,
            action,
        } => deploy_owasp(&query, &output_dir, &action),
        OwaspAction::Benchmark { query } => show_benchmark(&query),
    }
}

fn show_coverage() -> Result<()> {
    let cov = owasp::analyze_coverage();
    println!(
        "OWASP Benchmark Coverage: {}/{} categories ({:.0}%)\n",
        cov.covered_categories, cov.total_categories, cov.coverage_pct
    );
    let header = format!(
        "{:<25} {:<10} {:<8} {:<8} {:<8} Deploy?",
        "Category", "CWE", "Terrain", "Probe", "CWE DB"
    );
    println!("{header}");
    println!("{}", "-".repeat(75));
    for d in &cov.details {
        let check = |b: bool| if b { "✓" } else { "✗" };
        println!(
            "{:<25} {:<10} {:<8} {:<8} {:<8} {}",
            d.category,
            d.cwe_id,
            check(d.has_terrain_rule),
            check(d.has_exploit_probe),
            check(d.has_cwe_entry),
            if d.deployable { "YES" } else { "NO" }
        );
    }
    Ok(())
}

fn show_stats() -> Result<()> {
    let gt = owasp::ground_truth();
    println!(
        "OWASP Benchmark v{} — {} total test cases\n",
        gt.version, gt.total_cases
    );
    println!("{:<15} {:>8} {:>8} {:>8}", "Category", "Total", "TP", "FP");
    println!("{}", "-".repeat(45));
    let mut keys: Vec<_> = gt.category_counts.keys().collect();
    keys.sort();
    for key in keys {
        let s = &gt.category_counts[key];
        println!(
            "{:<15} {:>8} {:>8} {:>8}",
            key, s.total, s.true_positive, s.false_positive
        );
    }
    Ok(())
}

fn generate_template(query: &str, output_dir: &str) -> Result<()> {
    let cat = owasp::resolve_query(query).ok_or_else(|| {
        anyhow::anyhow!(
            "Unknown OWASP category: '{query}'. Try 'powderfinger owasp list' to see options."
        )
    })?;

    println!("Generating template for: {} ({})", cat.name(), cat.cwe_id());

    let entry = owasp::generate_owasp_template(&cat).map_err(|e| anyhow::anyhow!("{e}"))?;

    let dir = format!("{}/owasp-{}", output_dir, cat.cwe_id().to_lowercase());
    std::fs::create_dir_all(&dir)?;

    let tf_path = format!("{dir}/main.tf");
    std::fs::write(&tf_path, &entry.template.main_tf)?;
    println!(
        "  Wrote: {tf_path} ({} bytes)",
        entry.template.main_tf.len()
    );

    if !entry.template.variables_tf.is_empty() {
        let var_path = format!("{dir}/variables.tf");
        std::fs::write(&var_path, &entry.template.variables_tf)?;
        println!("  Wrote: {var_path}");
    }
    if !entry.template.outputs_tf.is_empty() {
        let out_path = format!("{dir}/outputs.tf");
        std::fs::write(&out_path, &entry.template.outputs_tf)?;
        println!("  Wrote: {out_path}");
    }
    if !entry.template.providers_tf.is_empty() {
        let prov_path = format!("{dir}/provider.tf");
        std::fs::write(&prov_path, &entry.template.providers_tf)?;
        println!("  Wrote: {prov_path}");
    }

    println!("\nTo deploy: cd {dir} && terraform init && terraform plan");
    Ok(())
}

fn list_categories() -> Result<()> {
    println!("OWASP Benchmark v1.2 Categories:\n");
    let header = format!("{:<25} {:<10} Description", "Category", "CWE");
    println!("{header}");
    println!("{}", "-".repeat(65));
    for cat in owasp::OwaspCategory::all() {
        let desc = match cat {
            owasp::OwaspCategory::PathTraversal => "File path manipulation",
            owasp::OwaspCategory::CommandInjection => "OS command injection",
            owasp::OwaspCategory::CrossSiteScripting => "Reflected/stored XSS",
            owasp::OwaspCategory::SqlInjection => "SQL query injection",
            owasp::OwaspCategory::LdapInjection => "LDAP filter injection",
            owasp::OwaspCategory::WeakCrypto => "Weak cryptographic algorithms",
            owasp::OwaspCategory::WeakHash => "Weak hashing algorithms",
            owasp::OwaspCategory::WeakRandom => "Predictable random values",
            owasp::OwaspCategory::TrustBoundary => "Trust boundary violation",
            owasp::OwaspCategory::SecureCookie => "Missing cookie security flags",
            owasp::OwaspCategory::XPathInjection => "XPath query injection",
        };
        println!("{:<25} {:<10} {}", cat.name(), cat.cwe_id(), desc);
    }
    println!("\nUse: powderfinger owasp generate <category-or-cwe>");
    Ok(())
}

fn deploy_owasp(query: &str, output_dir: &str, action: &str) -> Result<()> {
    let cat = owasp::resolve_query(query).ok_or_else(|| {
        anyhow::anyhow!(
            "Unknown OWASP category: '{query}'. Try 'powderfinger owasp list' to see options."
        )
    })?;

    let cwe_id = cat.cwe_id();
    println!("OWASP Deploy: {} ({})", cat.name(), cwe_id);

    // Step 1: Generate infrastructure template
    let entry = owasp::generate_owasp_template(&cat).map_err(|e| anyhow::anyhow!("{e}"))?;

    let dir = format!("{output_dir}/owasp-{}", cwe_id.to_lowercase());
    std::fs::create_dir_all(&dir)?;

    std::fs::write(format!("{dir}/main.tf"), &entry.template.main_tf)?;
    if !entry.template.variables_tf.is_empty() {
        std::fs::write(format!("{dir}/variables.tf"), &entry.template.variables_tf)?;
    }
    if !entry.template.outputs_tf.is_empty() {
        std::fs::write(format!("{dir}/outputs.tf"), &entry.template.outputs_tf)?;
    }
    if !entry.template.providers_tf.is_empty() {
        std::fs::write(format!("{dir}/provider.tf"), &entry.template.providers_tf)?;
    }
    println!("  Infrastructure template written to {dir}/");

    // Step 2: Generate vulnerable app code (if applicable)
    if let Some(app) = pf_terraform::vuln_apps::vuln_app_for_cwe(cwe_id) {
        let app_dir = format!("{dir}/app");
        std::fs::create_dir_all(&app_dir)?;
        for (path, content) in &app.files {
            let full_path = format!("{app_dir}/{path}");
            if let Some(parent) = std::path::Path::new(&full_path).parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(&full_path, content)?;
        }
        println!(
            "  Vulnerable app ({}) written to {app_dir}/ ({} files)",
            app.name,
            app.files.len()
        );
    } else {
        println!("  No application-layer code needed (infrastructure-only vulnerability)");
    }

    // Step 3: Execute action
    match action {
        "generate" => {
            println!("\nGenerated. To deploy:");
            println!("  cd {dir} && terraform init && terraform plan");
        }
        "plan" | "apply" | "destroy" => {
            println!("\nRunning terraform {action}...");
            let mut init_cmd = Command::new("terraform");
            init_cmd
                .args(["init", "-no-color", "-input=false"])
                .current_dir(&dir);
            let init_out = cmd_output_with_timeout(init_cmd, TF_INIT_TIMEOUT)
                .map_err(|e| anyhow::anyhow!("terraform init failed: {e}"))?;
            if !init_out.status.success() {
                return Err(anyhow::anyhow!("terraform init failed"));
            }
            let mut tf_args = vec![action];
            if action == "apply" || action == "destroy" {
                tf_args.push("-auto-approve");
            }
            tf_args.push("-no-color");
            let mut tf_cmd = Command::new("terraform");
            tf_cmd.args(&tf_args).current_dir(&dir);
            let tf_out = cmd_output_with_timeout(tf_cmd, TF_OP_TIMEOUT)
                .map_err(|e| anyhow::anyhow!("terraform {action} failed: {e}"))?;
            if !tf_out.status.success() {
                return Err(anyhow::anyhow!("terraform {action} failed"));
            }
            println!("\nterraform {action} complete.");
        }
        _ => {
            return Err(anyhow::anyhow!(
                "Unknown action '{action}'. Use: generate, plan, apply, destroy"
            ));
        }
    }

    Ok(())
}

fn show_top10(filter: Option<&str>) -> Result<()> {
    let cov = owasp_top10::analyze_top10_coverage();

    if let Some(query) = filter {
        let cat = owasp_top10::OwaspTop10::from_query(query).ok_or_else(|| {
            anyhow::anyhow!("Unknown OWASP Top 10 category: '{query}'. Use A01-A10.")
        })?;
        let detail = cov
            .categories
            .iter()
            .find(|c| c.code == cat.code())
            .ok_or_else(|| anyhow::anyhow!("Category {} not found in coverage data", cat.code()))?;
        println!(
            "{} — {} ({} CWEs)\n",
            detail.code, detail.name, detail.total_cwes
        );
        println!(
            "Deployable: {}/{} ({:.0}%)\n",
            detail.deployable_cwes, detail.total_cwes, detail.coverage_pct
        );
        if !detail.deployable_list.is_empty() {
            println!("✓ Deployable CWEs:");
            for cwe in &detail.deployable_list {
                println!("  {cwe}");
            }
        }
        if !detail.missing_list.is_empty() {
            println!("\n✗ Missing CWEs (need terrain rules):");
            for cwe in &detail.missing_list {
                println!("  {cwe}");
            }
        }
        return Ok(());
    }

    println!(
        "OWASP Top 10:2025 Coverage — {}/{} CWEs deployable ({:.0}%)\n",
        cov.deployable_cwes, cov.total_cwes, cov.coverage_pct
    );
    println!(
        "{:<6} {:<40} {:>6} {:>8} {:>7}",
        "Code", "Category", "CWEs", "Deploy", "Pct"
    );
    println!("{}", "-".repeat(72));
    for cat in &cov.categories {
        println!(
            "{:<6} {:<40} {:>6} {:>8} {:>6.0}%",
            cat.code, cat.name, cat.total_cwes, cat.deployable_cwes, cat.coverage_pct
        );
    }
    println!("\nUse: powderfinger owasp top10 <category> for details");
    Ok(())
}

fn show_benchmark(query: &str) -> Result<()> {
    let summaries = benchmark_index::benchmark_summary();
    if query == "all" || query == "summary" {
        println!("OWASP Benchmark v1.2 — 2,740 test cases\n");
        println!(
            "{:<10} {:<25} {:>6} {:>6} {:>6} {:>10}",
            "CWE", "Category", "Total", "TP", "FP", "Deployable"
        );
        println!("{}", "-".repeat(72));
        for s in &summaries {
            println!(
                "{:<10} {:<25} {:>6} {:>6} {:>6} {:>10}",
                s.cwe_id,
                s.category,
                s.total_cases,
                s.true_positives,
                s.false_positives,
                if s.deployable { "yes" } else { "no" }
            );
        }
        let total: u32 = summaries.iter().map(|s| s.total_cases).sum();
        let deployable = summaries.iter().filter(|s| s.deployable).count();
        println!(
            "\nTotal: {} cases, {}/{} categories deployable",
            total,
            deployable,
            summaries.len()
        );
        return Ok(());
    }

    let results = benchmark_index::search_test_cases(query);
    if results.is_empty() {
        println!("No OWASP Benchmark test cases found for: {query}");
        return Ok(());
    }
    println!("OWASP Benchmark test cases matching '{query}':\n");
    for r in &results {
        let total = r.true_positives + r.false_positives;
        println!(
            "  {} ({}): tests {}-{} ({} total, {} TP, {} FP)",
            r.cwe_id, r.category, r.start, r.end, total, r.true_positives, r.false_positives
        );
    }
    Ok(())
}

/// Run a command with a wall-clock timeout.
fn cmd_output_with_timeout(mut cmd: Command, timeout: Duration) -> io::Result<Output> {
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    let mut stdout_pipe = child.stdout.take().expect("piped stdout");
    let mut stderr_pipe = child.stderr.take().expect("piped stderr");
    let stdout_handle = thread::spawn(move || {
        let mut buf = Vec::new();
        stdout_pipe
            .read_to_end(&mut buf)
            .map_err(|e| io::Error::other(format!("stdout read: {e}")))?;
        Ok::<Vec<u8>, io::Error>(buf)
    });
    let stderr_handle = thread::spawn(move || {
        let mut buf = Vec::new();
        stderr_pipe
            .read_to_end(&mut buf)
            .map_err(|e| io::Error::other(format!("stderr read: {e}")))?;
        Ok::<Vec<u8>, io::Error>(buf)
    });

    let status = match child.wait_timeout(timeout) {
        Ok(Some(s)) => s,
        Ok(None) => {
            let _ = child.kill();
            let _ = child.wait();
            let _ = stdout_handle.join();
            let _ = stderr_handle.join();
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("terraform timed out after {timeout:?}"),
            ));
        }
        Err(e) => {
            let _ = child.kill();
            let _ = child.wait();
            let _ = stdout_handle.join();
            let _ = stderr_handle.join();
            return Err(e);
        }
    };

    let stdout = stdout_handle
        .join()
        .unwrap_or_else(|_| Ok(Vec::new()))
        .map_err(|e| io::Error::other(format!("stdout thread: {e}")))?;
    let stderr = stderr_handle
        .join()
        .unwrap_or_else(|_| Ok(Vec::new()))
        .map_err(|e| io::Error::other(format!("stderr thread: {e}")))?;
    Ok(Output {
        status,
        stdout,
        stderr,
    })
}
