//! HTTP-probe end-to-end tests for [`crate::executor::execute_http_probe`].
//!
//! These tests stand up a tiny `TcpListener` on `127.0.0.1`, write a fake
//! `terraform.tfstate` whose `webapp_url` output points at the loopback
//! port, and then exercise the full HTTP code path end-to-end (terraform
//! output resolution → curl invocation → status/body assertion).
//!
//! Included from `executor.rs` via `#[path = "executor_http_tests.rs"]`.

use crate::executor::ExecutionContext;
use crate::probes::{Probe, ProbeKind};
use crate::test_mocks::{ENV_LOCK, push_tf, reset};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::thread;
use std::time::Duration;
use tempfile::tempdir;

fn probe(kind: ProbeKind) -> Probe {
    Probe::new(kind, "CWE-000", "test probe", "target", "expected")
}

/// Set up the mock-response queue so `tf_output` returns fake values instead
/// of shelling out to `terraform` (which may not be installed in CI).
/// Call order matches `execute_probes`: resource_group_name first, webapp_url second.
fn mock_tf_for_http(port: u16) {
    reset();
    push_tf(Some("rg-fake"));
    push_tf(Some(&format!("http://127.0.0.1:{port}/")));
}

/// Spawn an HTTP server on 127.0.0.1 that serves connections in a loop.
/// The returned `JoinHandle` is intentionally not joined — the server thread
/// exits naturally when its next `accept()` returns `Err` (listener closed at
/// process exit) or when the process terminates.  Dropping the handle detaches
/// the thread, which prevents the hang that occurred when `handle.join()`
/// blocked on a second `accept()` that `curl` never triggered.
fn spawn_http_server(status: &'static str, body: &'static str) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    // Pre-compute the response once — status and body are static.
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let response_bytes = response.into_bytes();
    thread::spawn(move || {
        loop {
            let (mut stream, _) = match listener.accept() {
                Ok(s) => s,
                Err(_) => return,
            };
            // Drain the request so curl doesn't see a broken pipe.
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let _ = stream.read(&mut [0u8; 1024]);
            let _ = stream.write_all(&response_bytes);
            let _ = stream.flush();
        }
    });
    port
}

fn write_state(dir: &Path, port: u16) {
    let state = format!(
        r#"{{
  "version": 4,
  "terraform_version": "1.5.0",
  "serial": 1,
  "lineage": "pf-validator-test",
  "outputs": {{
    "resource_group_name": {{"value": "rg-fake", "type": "string"}},
    "webapp_url": {{"value": "http://127.0.0.1:{port}/", "type": "string"}}
  }},
  "resources": []
}}"#
    );
    std::fs::write(dir.join("terraform.tfstate"), state).expect("write state");
}

#[test]
fn http_probe_pass_with_body_match() {
    let _guard = ENV_LOCK.read().unwrap_or_else(|e| e.into_inner());
    let port = spawn_http_server("200 OK", "hello-evidence-token");
    let dir = tempdir().expect("tempdir");
    write_state(dir.path(), port);
    mock_tf_for_http(port);
    let mut ctx = ExecutionContext::new(dir.path().to_string_lossy().into_owned());
    let mut p = probe(ProbeKind::HttpProbe);
    p.expected_behavior = "evidence-token".into();
    let results = crate::executor::execute_probes(std::slice::from_ref(&p), &mut ctx);
    assert!(results[0].passed, "result: {:?}", results[0]);
    assert!(results[0].actual_behavior.contains("HTTP 200"));
    // Resource group should now be cached from terraform output.
    assert_eq!(ctx.resource_group.as_deref(), Some("rg-fake"));
}

#[test]
fn http_probe_fail_when_body_missing() {
    let _guard = ENV_LOCK.read().unwrap_or_else(|e| e.into_inner());
    let port = spawn_http_server("200 OK", "nothing-useful");
    let dir = tempdir().expect("tempdir");
    write_state(dir.path(), port);
    mock_tf_for_http(port);
    let mut ctx = ExecutionContext::new(dir.path().to_string_lossy().into_owned());
    let mut p = probe(ProbeKind::HttpProbe);
    p.expected_behavior = "missing-token".into();
    let results = crate::executor::execute_probes(std::slice::from_ref(&p), &mut ctx);
    assert!(!results[0].passed);
    assert!(results[0].actual_behavior.contains("missing"));
}

#[test]
fn http_probe_pass_when_no_expected() {
    let _guard = ENV_LOCK.read().unwrap_or_else(|e| e.into_inner());
    let port = spawn_http_server("200 OK", "anything");
    let dir = tempdir().expect("tempdir");
    write_state(dir.path(), port);
    mock_tf_for_http(port);
    let mut ctx = ExecutionContext::new(dir.path().to_string_lossy().into_owned());
    let mut p = probe(ProbeKind::HttpProbe);
    p.expected_behavior = String::new();
    let results = crate::executor::execute_probes(std::slice::from_ref(&p), &mut ctx);
    assert!(results[0].passed);
}

#[test]
fn http_probe_fail_on_5xx() {
    let _guard = ENV_LOCK.read().unwrap_or_else(|e| e.into_inner());
    let port = spawn_http_server("500 Internal Server Error", "boom");
    let dir = tempdir().expect("tempdir");
    write_state(dir.path(), port);
    mock_tf_for_http(port);
    let mut ctx = ExecutionContext::new(dir.path().to_string_lossy().into_owned());
    let p = probe(ProbeKind::HttpProbe);
    let results = crate::executor::execute_probes(std::slice::from_ref(&p), &mut ctx);
    assert!(!results[0].passed);
    assert!(results[0].actual_behavior.contains("HTTP 500"));
}

/// Regression test for issue #203: spawn_http_server must accept multiple
/// TCP connections. The old bounded `for _ in 0..1` loop accepted exactly
/// one connection, causing hangs when the probe (or curl) made a second
/// connection attempt (e.g. on 5xx retry or connection reuse).
#[test]
fn spawn_http_server_accepts_multiple_connections() {
    let port = spawn_http_server("200 OK", "multi");
    let addr = format!("127.0.0.1:{port}");

    // Make 3 sequential connections — all must succeed within 2s each.
    for i in 0..3 {
        let mut stream = TcpStream::connect_timeout(&addr.parse().unwrap(), Duration::from_secs(2))
            .unwrap_or_else(|e| panic!("connection {i} failed: {e}"));
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        write!(stream, "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n").unwrap();
        let mut buf = Vec::new();
        let _ = stream.read_to_end(&mut buf);
        let response = String::from_utf8_lossy(&buf);
        assert!(
            response.contains("200 OK"),
            "connection {i}: expected 200 OK, got: {response}"
        );
        assert!(
            response.contains("multi"),
            "connection {i}: body missing, got: {response}"
        );
    }
}

/// Regression test for issue #203: without push_tf mocks pointing at a real
/// URL, execute_probes fails with "Could not resolve web app URL" — exactly
/// the symptom users saw before the fix.
#[test]
fn regression_issue_203_no_url_returns_unresolved() {
    let _guard = ENV_LOCK.read().unwrap_or_else(|e| e.into_inner());
    reset();
    push_tf(None); // resource_group_name → None
    push_tf(None); // webapp_url → None
    let dir = tempdir().expect("tempdir");
    let mut ctx = ExecutionContext::new(dir.path().to_string_lossy().into_owned());
    let p = probe(ProbeKind::HttpProbe);
    let results = crate::executor::execute_probes(std::slice::from_ref(&p), &mut ctx);
    assert!(!results[0].passed);
    assert!(
        results[0].actual_behavior.contains("Could not resolve"),
        "Expected 'Could not resolve' but got: {}",
        results[0].actual_behavior
    );
}

/// Regression test for issue #203: the two previously-flaky tests must
/// complete within a bounded time. This test exercises the exact scenario
/// (5xx response served unboundedly) and asserts it finishes promptly.
#[test]
fn http_probe_5xx_completes_within_timeout() {
    let _guard = ENV_LOCK.read().unwrap_or_else(|e| e.into_inner());
    let port = spawn_http_server("500 Internal Server Error", "err");
    let dir = tempdir().expect("tempdir");
    write_state(dir.path(), port);
    mock_tf_for_http(port);
    let mut ctx = ExecutionContext::new(dir.path().to_string_lossy().into_owned());
    let p = probe(ProbeKind::HttpProbe);

    let start = std::time::Instant::now();
    let results = crate::executor::execute_probes(std::slice::from_ref(&p), &mut ctx);
    let elapsed = start.elapsed();

    assert!(!results[0].passed);
    // Must complete in under 15s (curl --max-time is 10s).
    // Old code would hang forever.
    assert!(
        elapsed < Duration::from_secs(15),
        "probe took {elapsed:?} — possible hang regression (issue #203)"
    );
}
