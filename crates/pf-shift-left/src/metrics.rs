//! Prometheus metrics registry.

use prometheus::{
    CounterVec, Histogram, HistogramOpts, Opts, Registry, register_counter_vec_with_registry,
    register_histogram_with_registry,
};

#[derive(Debug)]
pub struct Metrics {
    pub registry: Registry,
    pub events_received: CounterVec,
    pub events_processed: CounterVec,
    pub findings: CounterVec,
    pub assessments_published: CounterVec,
    pub errors: CounterVec,
    pub arm_latency: Histogram,
}

impl Default for Metrics {
    fn default() -> Self {
        Self::new()
    }
}

impl Metrics {
    pub fn new() -> Self {
        let registry = Registry::new();
        let events_received = register_counter_vec_with_registry!(
            Opts::new("pf_shift_left_events_received_total", "events received"),
            &["type"],
            registry
        )
        .expect("counter");
        let events_processed = register_counter_vec_with_registry!(
            Opts::new("pf_shift_left_events_processed_total", "events processed"),
            &["result"],
            registry
        )
        .expect("counter");
        let findings = register_counter_vec_with_registry!(
            Opts::new("pf_shift_left_findings_total", "scanner findings"),
            &["severity"],
            registry
        )
        .expect("counter");
        let assessments_published = register_counter_vec_with_registry!(
            Opts::new(
                "pf_shift_left_assessments_published_total",
                "Defender assessments PUT"
            ),
            &["result"],
            registry
        )
        .expect("counter");
        let errors = register_counter_vec_with_registry!(
            Opts::new("pf_shift_left_errors_total", "stage errors"),
            &["stage"],
            registry
        )
        .expect("counter");
        let arm_latency = register_histogram_with_registry!(
            HistogramOpts::new("pf_shift_left_arm_latency_seconds", "ARM GET latency"),
            registry
        )
        .expect("histogram");

        Self {
            registry,
            events_received,
            events_processed,
            findings,
            assessments_published,
            errors,
            arm_latency,
        }
    }

    pub fn render(&self) -> String {
        use prometheus::Encoder;
        let encoder = prometheus::TextEncoder::new();
        let mfs = self.registry.gather();
        let mut buf = Vec::new();
        if let Err(e) = encoder.encode(&mfs, &mut buf) {
            tracing::warn!("prometheus encode failed: {e}");
            return String::new();
        }
        match String::from_utf8(buf) {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!("prometheus output was not valid UTF-8: {e}");
                String::new()
            }
        }
    }
}
