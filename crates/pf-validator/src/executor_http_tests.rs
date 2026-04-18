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
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::thread;
use tempfile::tempdir;

fn probe(kind: ProbeKind) -> Probe {
    Probe::new(kind, "CWE-000", "test probe", "target", "expected")
}

/// Spawn a single-shot HTTP server on 127.0.0.1 that responds to `responses`
/// connections with the given status line and body.
fn spawn_http_server(
    responses: usize,
    status: &'static str,
    body: &'static str,
) -> (u16, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let handle = thread::spawn(move || {
        for _ in 0..responses {
            let (mut stream, _) = match listener.accept() {
                Ok(s) => s,
                Err(_) => return,
            };
            let _ = read_request(&mut stream);
            let response = format!(
                "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(response.as_bytes());
            let _ = stream.flush();
        }
    });
    (port, handle)
}

fn read_request(stream: &mut TcpStream) -> std::io::Result<()> {
    let mut buf = [0u8; 1024];
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
    let _ = stream.read(&mut buf)?;
    Ok(())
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
    let (port, handle) = spawn_http_server(1, "200 OK", "hello-evidence-token");
    let dir = tempdir().expect("tempdir");
    write_state(dir.path(), port);
    let mut ctx = ExecutionContext::new(dir.path().to_string_lossy().into_owned());
    let mut p = probe(ProbeKind::HttpProbe);
    p.expected_behavior = "evidence-token".into();
    let results = crate::executor::execute_probes(std::slice::from_ref(&p), &mut ctx);
    let _ = handle.join();
    assert!(results[0].passed, "result: {:?}", results[0]);
    assert!(results[0].actual_behavior.contains("HTTP 200"));
    // Resource group should now be cached from terraform output.
    assert_eq!(ctx.resource_group.as_deref(), Some("rg-fake"));
}

#[test]
fn http_probe_fail_when_body_missing() {
    let (port, handle) = spawn_http_server(1, "200 OK", "nothing-useful");
    let dir = tempdir().expect("tempdir");
    write_state(dir.path(), port);
    let mut ctx = ExecutionContext::new(dir.path().to_string_lossy().into_owned());
    let mut p = probe(ProbeKind::HttpProbe);
    p.expected_behavior = "missing-token".into();
    let results = crate::executor::execute_probes(std::slice::from_ref(&p), &mut ctx);
    let _ = handle.join();
    assert!(!results[0].passed);
    assert!(results[0].actual_behavior.contains("missing"));
}

#[test]
fn http_probe_pass_when_no_expected() {
    let (port, handle) = spawn_http_server(1, "200 OK", "anything");
    let dir = tempdir().expect("tempdir");
    write_state(dir.path(), port);
    let mut ctx = ExecutionContext::new(dir.path().to_string_lossy().into_owned());
    let mut p = probe(ProbeKind::HttpProbe);
    p.expected_behavior = String::new();
    let results = crate::executor::execute_probes(std::slice::from_ref(&p), &mut ctx);
    let _ = handle.join();
    assert!(results[0].passed);
}

#[test]
fn http_probe_fail_on_5xx() {
    let (port, handle) = spawn_http_server(1, "500 Internal Server Error", "boom");
    let dir = tempdir().expect("tempdir");
    write_state(dir.path(), port);
    let mut ctx = ExecutionContext::new(dir.path().to_string_lossy().into_owned());
    let p = probe(ProbeKind::HttpProbe);
    let results = crate::executor::execute_probes(std::slice::from_ref(&p), &mut ctx);
    let _ = handle.join();
    assert!(!results[0].passed);
    assert!(results[0].actual_behavior.contains("HTTP 500"));
}
