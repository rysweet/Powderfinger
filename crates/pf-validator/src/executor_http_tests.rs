//! HTTP-probe end-to-end tests for [`crate::executor::execute_http_probe`].
//!
//! These tests stand up a tiny `TcpListener` on `127.0.0.1`, inject mock
//! `push_tf()` responses so `tf_output("resource_group_name")` and
//! `tf_output("webapp_url")` resolve without a real `terraform` binary,
//! and then exercise the full HTTP code path end-to-end.
//!
//! Included from `executor.rs` via `#[path = "executor_http_tests.rs"]`.

use crate::executor::ExecutionContext;
use crate::probes::{Probe, ProbeKind};
use crate::test_mocks::{push_tf, reset};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::thread;
use tempfile::tempdir;

fn probe(kind: ProbeKind) -> Probe {
    Probe::new(kind, "CWE-000", "test probe", "target", "expected")
}

/// Push the two `tf_output` mocks that `execute_probes` consumes in FIFO order:
/// 1. `resource_group_name` → `"rg-fake"`
/// 2. `webapp_url` → `"http://127.0.0.1:{port}/"`
fn mock_tf_for_http(port: u16) {
    reset();
    push_tf(Some("rg-fake"));
    push_tf(Some(&format!("http://127.0.0.1:{port}/")));
}

/// Spawn an HTTP server on `127.0.0.1` that accepts connections in an
/// infinite loop, responding with the given status/body. The server thread
/// is detached — it runs until the process exits. Returns the bound port.
///
/// **No `JoinHandle` is returned** — this is intentional. The previous
/// bounded-loop + `handle.join()` design caused hangs when the server
/// expected more connections than the test ever made (issue #203).
fn spawn_http_server(status: &'static str, body: &'static str) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    thread::spawn(move || {
        loop {
            let (mut stream, _) = match listener.accept() {
                Ok(s) => s,
                Err(_) => return,
            };
            // Drain the request before responding.
            let mut buf = [0u8; 1024];
            let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
            let _ = stream.read(&mut buf);
            let _ = stream.write_all(response.as_bytes());
            let _ = stream.flush();
        }
    });
    port
}

// ---------------------------------------------------------------------------
// Regression test: without push_tf mocks, execute_probes fails to resolve
// the webapp URL (reproduces the issue #203 regression).
// ---------------------------------------------------------------------------

#[test]
fn regression_issue_203_no_url_returns_unresolved() {
    reset();
    // Simulate the regression scenario: tf_output returns None for both keys,
    // so resolve_webapp_url falls through to az_query (also absent) → None.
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

// ---------------------------------------------------------------------------
// Regression test: HTTP probe completes within a bounded time even when the
// server returns 5xx. Proves the hang fix is intact — the old bounded-loop
// server would block if `responses` count didn't match actual connections.
// ---------------------------------------------------------------------------

#[test]
fn regression_http_probe_5xx_completes_within_timeout() {
    let start = std::time::Instant::now();
    let port = spawn_http_server("500 Internal Server Error", "boom");
    mock_tf_for_http(port);
    let dir = tempdir().expect("tempdir");
    let mut ctx = ExecutionContext::new(dir.path().to_string_lossy().into_owned());
    let p = probe(ProbeKind::HttpProbe);
    let _results = crate::executor::execute_probes(std::slice::from_ref(&p), &mut ctx);
    let elapsed = start.elapsed();
    assert!(
        elapsed.as_secs() < 15,
        "HTTP probe took {elapsed:?} — possible hang regression"
    );
}

// ---------------------------------------------------------------------------
// Original 4 tests — updated to use mock_tf_for_http() and unbounded server.
// ---------------------------------------------------------------------------

#[test]
fn http_probe_pass_with_body_match() {
    let port = spawn_http_server("200 OK", "hello-evidence-token");
    mock_tf_for_http(port);
    let dir = tempdir().expect("tempdir");
    let mut ctx = ExecutionContext::new(dir.path().to_string_lossy().into_owned());
    let mut p = probe(ProbeKind::HttpProbe);
    p.expected_behavior = "evidence-token".into();
    let results = crate::executor::execute_probes(std::slice::from_ref(&p), &mut ctx);
    assert!(results[0].passed, "result: {:?}", results[0]);
    assert!(results[0].actual_behavior.contains("HTTP 200"));
    assert_eq!(ctx.resource_group.as_deref(), Some("rg-fake"));
}

#[test]
fn http_probe_fail_when_body_missing() {
    let port = spawn_http_server("200 OK", "nothing-useful");
    mock_tf_for_http(port);
    let dir = tempdir().expect("tempdir");
    let mut ctx = ExecutionContext::new(dir.path().to_string_lossy().into_owned());
    let mut p = probe(ProbeKind::HttpProbe);
    p.expected_behavior = "missing-token".into();
    let results = crate::executor::execute_probes(std::slice::from_ref(&p), &mut ctx);
    assert!(!results[0].passed);
    assert!(results[0].actual_behavior.contains("missing"));
}

#[test]
fn http_probe_pass_when_no_expected() {
    let port = spawn_http_server("200 OK", "anything");
    mock_tf_for_http(port);
    let dir = tempdir().expect("tempdir");
    let mut ctx = ExecutionContext::new(dir.path().to_string_lossy().into_owned());
    let mut p = probe(ProbeKind::HttpProbe);
    p.expected_behavior = String::new();
    let results = crate::executor::execute_probes(std::slice::from_ref(&p), &mut ctx);
    assert!(results[0].passed);
}

#[test]
fn http_probe_fail_on_5xx() {
    let port = spawn_http_server("500 Internal Server Error", "boom");
    mock_tf_for_http(port);
    let dir = tempdir().expect("tempdir");
    let mut ctx = ExecutionContext::new(dir.path().to_string_lossy().into_owned());
    let p = probe(ProbeKind::HttpProbe);
    let results = crate::executor::execute_probes(std::slice::from_ref(&p), &mut ctx);
    assert!(!results[0].passed);
    assert!(results[0].actual_behavior.contains("HTTP 500"));
}

// ---------------------------------------------------------------------------
// Server reuse: proves the unbounded server handles multiple connections.
// ---------------------------------------------------------------------------

#[test]
fn spawn_http_server_accepts_multiple_connections() {
    let port = spawn_http_server("200 OK", "multi");
    let addr = format!("127.0.0.1:{port}");
    for _ in 0..3 {
        let mut stream = std::net::TcpStream::connect(&addr).expect("connect");
        stream
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .expect("write");
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).expect("read");
        let resp = String::from_utf8_lossy(&buf);
        assert!(resp.contains("200 OK"), "bad response: {resp}");
    }
}
