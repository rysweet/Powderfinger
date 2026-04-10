//! CLI handlers for the `dashboard` subcommand (OTEL observability).

use anyhow::Result;

/// Start the OTEL dashboard (Jaeger + Grafana via docker-compose).
pub fn up() -> Result<()> {
    let compose_path = "docker/otel-dashboard.yaml";
    if !std::path::Path::new(compose_path).exists() {
        println!("Dashboard compose file not found at {compose_path}");
        println!("Creating default configuration...");
        create_default_compose()?;
    }

    println!("Starting OTEL dashboard...");
    let status = std::process::Command::new("docker")
        .args(["compose", "-f", compose_path, "up", "-d"])
        .status()?;

    if status.success() {
        println!("\n╔══ Dashboard Running ══╗");
        println!("║ Jaeger UI:   http://localhost:16686");
        println!("║ OTLP gRPC:   localhost:4317");
        println!("║ OTLP HTTP:   localhost:4318");
        println!("╚════════════════════════╝");
        println!("\nUse --otel-endpoint http://localhost:4317 with other commands.");
    } else {
        anyhow::bail!("Failed to start dashboard. Is Docker installed?");
    }
    Ok(())
}

/// Stop the OTEL dashboard.
pub fn down() -> Result<()> {
    let compose_path = "docker/otel-dashboard.yaml";
    let status = std::process::Command::new("docker")
        .args(["compose", "-f", compose_path, "down"])
        .status()?;
    if status.success() {
        println!("Dashboard stopped.");
    } else {
        println!("Warning: docker compose down returned non-zero status.");
    }
    Ok(())
}

/// Show dashboard status.
pub fn status() -> Result<()> {
    let compose_path = "docker/otel-dashboard.yaml";
    if !std::path::Path::new(compose_path).exists() {
        println!("Dashboard not configured. Run `powderfinger dashboard up` first.");
        return Ok(());
    }
    let output = std::process::Command::new("docker")
        .args(["compose", "-f", compose_path, "ps", "--format", "table"])
        .output()?;
    println!("{}", String::from_utf8_lossy(&output.stdout));
    Ok(())
}

fn create_default_compose() -> Result<()> {
    std::fs::create_dir_all("docker")?;
    let compose = r#"# Powderfinger OTEL Dashboard
services:
  jaeger:
    image: jaegertracing/all-in-one:1.57
    ports:
      - "16686:16686"   # Jaeger UI
      - "4317:4317"     # OTLP gRPC
      - "4318:4318"     # OTLP HTTP
    environment:
      - COLLECTOR_OTLP_ENABLED=true
"#;
    std::fs::write("docker/otel-dashboard.yaml", compose)?;
    println!("  Created docker/otel-dashboard.yaml");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_create_default_compose() {
        let tmp = tempfile::TempDir::new().unwrap();
        let orig = std::env::current_dir().unwrap();
        std::env::set_current_dir(tmp.path()).unwrap();
        let result = create_default_compose();
        std::env::set_current_dir(orig).unwrap();
        assert!(result.is_ok());
    }
}
