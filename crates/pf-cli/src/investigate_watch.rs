//! CLI handler for `investigate watch` — event-driven investigator.

use anyhow::Result;

/// Run `investigate watch` — event-driven investigator.
///
/// Loads the watch YAML config, polls Azure Activity Log via `az`, and for
/// every match spawns `powderfinger investigate run` with the mapped
/// investigation pattern. If `once` is true, exits after the first dispatch.
pub async fn watch(
    config_path: &str,
    once: bool,
    dispatch_binary: Option<&str>,
    output_dir: &str,
) -> Result<()> {
    use pf_watcher::{AzCliSource, ProcessDispatcher, WatchConfig, Watcher};
    use std::sync::Arc;

    let cfg = WatchConfig::from_yaml_file(config_path)
        .map_err(|e| anyhow::anyhow!("failed to load watch config {config_path}: {e}"))?;

    println!("╔══ Powderfinger Watch ══╗");
    println!("║ Subscription: {}", cfg.subscription);
    println!("║ Tenant:       {}", cfg.tenant);
    println!("║ Patterns:     {}", cfg.patterns.len());
    println!("║ Poll:         {}s", cfg.poll_interval.as_secs());
    if once {
        println!("║ Mode:         --once (exit after first dispatch)");
    }
    println!("╚═════════════════════════╝\n");

    let binary = dispatch_binary
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| {
            std::env::current_exe().unwrap_or_else(|_| std::path::PathBuf::from("powderfinger"))
        });

    let source = Arc::new(AzCliSource::default());
    let dispatcher = Arc::new(ProcessDispatcher::new(
        binary,
        std::path::PathBuf::from(output_dir),
    ));
    let mut watcher = Watcher::new(cfg, source, dispatcher);

    if once {
        let outcome = watcher
            .run_until_first_dispatch()
            .await
            .map_err(|e| anyhow::anyhow!("watch failed: {e}"))?;
        println!(
            "✓ Dispatched {} investigation(s) ({} matches observed)",
            outcome.dispatches, outcome.matches
        );
        Ok(())
    } else {
        watcher
            .run()
            .await
            .map_err(|e| anyhow::anyhow!("watch failed: {e}"))?;
        Ok(())
    }
}
