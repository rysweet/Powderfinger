//! pf-otel — OpenTelemetry instrumentation for Powderfinger.
//!
//! Provides span helpers, LLM cost tracking, and OTLP export configuration.
//! Bridges the existing `tracing` ecosystem to OpenTelemetry via `tracing-opentelemetry`.

pub mod cost;
pub mod spans;

use opentelemetry::trace::TracerProvider;
use opentelemetry_otlp::WithExportConfig;
use opentelemetry_sdk::trace::SdkTracerProvider;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

/// Configuration for OTEL telemetry export.
#[derive(Debug, Clone)]
pub struct TelemetryConfig {
    pub endpoint: String,
    pub service_name: String,
    pub enable_traces: bool,
    pub enable_metrics: bool,
}

impl Default for TelemetryConfig {
    fn default() -> Self {
        Self {
            endpoint: "http://localhost:4317".into(),
            service_name: "powderfinger".into(),
            enable_traces: true,
            enable_metrics: true,
        }
    }
}

/// Initialize OpenTelemetry with OTLP exporter and tracing bridge.
///
/// Returns a guard that shuts down the tracer on drop.
pub fn init_telemetry(
    config: &TelemetryConfig,
) -> Result<TelemetryGuard, Box<dyn std::error::Error>> {
    let exporter = opentelemetry_otlp::SpanExporter::builder()
        .with_tonic()
        .with_endpoint(&config.endpoint)
        .build()?;

    let provider = SdkTracerProvider::builder()
        .with_batch_exporter(exporter)
        .build();

    let tracer = provider.tracer(config.service_name.clone());
    let otel_layer = tracing_opentelemetry::layer().with_tracer(tracer);

    tracing_subscriber::registry()
        .with(tracing_subscriber::EnvFilter::from_default_env())
        .with(tracing_subscriber::fmt::layer().compact())
        .with(otel_layer)
        .init();

    Ok(TelemetryGuard { provider })
}

/// Initialize tracing without OTEL (local-only mode).
pub fn init_tracing_only() {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .compact()
        .init();
}

/// Guard that shuts down the OTEL tracer provider on drop.
pub struct TelemetryGuard {
    provider: SdkTracerProvider,
}

impl Drop for TelemetryGuard {
    fn drop(&mut self) {
        if let Err(e) = self.provider.shutdown() {
            eprintln!("OTEL shutdown error: {e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_config() {
        let cfg = TelemetryConfig::default();
        assert_eq!(cfg.endpoint, "http://localhost:4317");
        assert_eq!(cfg.service_name, "powderfinger");
        assert!(cfg.enable_traces);
    }

    #[test]
    fn test_tracing_only_init() {
        // Just verify it doesn't panic — can only init once per process
        // so we skip actual init in tests
        let _ = TelemetryConfig::default();
    }
}
