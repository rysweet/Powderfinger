# pf-validator Test Mock Infrastructure

The `pf-validator` crate provides a thread-local mock system that intercepts
`az` CLI and `terraform output` calls during tests. This lets HTTP probe tests
run end-to-end against a real loopback TCP server without requiring `terraform`
or `az` binaries on the test machine.

## Architecture

```
test code
  │
  ├─ push_tf("rg-fake")          ← enqueue mock responses (FIFO)
  ├─ push_tf("http://127.0.0.1:PORT/")
  │
  └─ execute_probes(...)
       │
       ├─ detect_resource_group()
       │    └─ tf_output("resource_group_name")
       │         └─ pop_tf() → Some("rg-fake")     ← dequeued first
       │
       └─ execute_http_probe()
            └─ resolve_webapp_url()
                 └─ tf_output("webapp_url")
                      └─ pop_tf() → Some("http://127.0.0.1:PORT/")  ← dequeued second
                           │
                           └─ curl http://127.0.0.1:PORT/  ← hits the test TCP server
```

### Key modules

| Module | Purpose |
|--------|---------|
| `test_mocks.rs` | Thread-local FIFO queues for `az` and `terraform` responses |
| `executor.rs` | Probe execution engine; calls `tf_output()` / `az_query()` which check mock queues first |
| `checkers.rs` | `resolve_webapp_url()` — tries `tf_output("webapp_url")` then falls back to `az webapp list` |
| `executor_http_tests.rs` | End-to-end HTTP probe tests using loopback TCP + mock queues |

## Mock API

All mock functions are `#[cfg(test)]`-only and live in `crate::test_mocks`.

### `reset()`

Clears both the `az` and `tf` mock queues. Call at the start of each test to
prevent stale responses from a prior test leaking through.

### `push_tf(response: Option<&str>)`

Enqueues a mock response for the next `tf_output()` call. Pass `Some("value")`
to simulate a successful terraform output, or `None` to simulate a missing key.

Responses are consumed in FIFO order. The call order within `execute_probes()`
is deterministic:

1. `tf_output("resource_group_name")` — called by `detect_resource_group()`
2. `tf_output("webapp_url")` — called by `resolve_webapp_url()`

So the standard mock setup is:

```rust
push_tf(Some("rg-fake"));                        // consumed first
push_tf(Some(&format!("http://127.0.0.1:{port}/"))); // consumed second
```

### `push_az(response: Option<&str>)`

Enqueues a mock response for the next `az_query()` call. Same FIFO semantics.

### `pop_tf()` / `pop_az()`

Called internally by `tf_output()` and `az_query()`. When a mock is available,
the real shell-out is skipped entirely. When the queue is empty, `pop_*` returns
`None` and the real binary is invoked — so a missed mock setup degrades to a
"binary not found" error rather than silent test pollution.

In non-test builds, `pop_tf()` / `pop_az()` are zero-cost `#[inline(always)]`
no-ops that always return `None`.

## Writing HTTP probe tests

### 1. Start a loopback TCP server

```rust
fn spawn_http_server(
    responses: usize,
    status: &'static str,
    body: &'static str,
) -> (u16, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let handle = thread::spawn(move || {
        for _ in 0..responses {
            let (mut stream, _) = listener.accept().unwrap();
            // read request, write response
        }
    });
    (port, handle)
}
```

The OS assigns a random available port. The returned `JoinHandle` can be joined
after `execute_probes()` returns to ensure the server thread exits cleanly.

### 2. Write a terraform state file

```rust
fn write_state(dir: &Path, port: u16) {
    let state = format!(r#"{{
  "version": 4,
  "outputs": {{
    "resource_group_name": {{"value": "rg-fake", "type": "string"}},
    "webapp_url": {{"value": "http://127.0.0.1:{port}/", "type": "string"}}
  }},
  "resources": []
}}"#);
    std::fs::write(dir.join("terraform.tfstate"), state).expect("write state");
}
```

This provides a realistic terraform state file. However, `execute_probes()` calls
`tf_output()` (which shells out to `terraform output`) **before** falling back to
state-file parsing. To avoid requiring the `terraform` binary, use mock queues.

### 3. Set up mock queues

```rust
use crate::test_mocks::{push_tf, reset};

// Helper: pre-load both tf_output() calls for HTTP probe tests.
fn mock_tf_for_http(port: u16) {
    reset();
    push_tf(Some("rg-fake"));
    push_tf(Some(&format!("http://127.0.0.1:{port}/")));
}
```

Call `mock_tf_for_http(port)` before `execute_probes()`. The `reset()` call
prevents queue pollution from prior tests running on the same thread.

### 4. Complete test example

```rust
#[test]
fn http_probe_pass_with_body_match() {
    let (port, handle) = spawn_http_server(1, "200 OK", "hello-evidence-token");
    let dir = tempdir().expect("tempdir");
    write_state(dir.path(), port);
    mock_tf_for_http(port);

    let mut ctx = ExecutionContext::new(dir.path().to_string_lossy().into_owned());
    let mut p = probe(ProbeKind::HttpProbe);
    p.expected_behavior = "evidence-token".into();

    let results = execute_probes(std::slice::from_ref(&p), &mut ctx);
    let _ = handle.join();

    assert!(results[0].passed, "result: {:?}", results[0]);
    assert!(results[0].actual_behavior.contains("HTTP 200"));
    assert_eq!(ctx.resource_group.as_deref(), Some("rg-fake"));
}
```

## URL resolution fallback chain

`resolve_webapp_url()` tries three sources in order:

| Priority | Source | Function | When used |
|----------|--------|----------|-----------|
| 1 | Mock queue | `pop_tf()` | Tests (mock loaded) |
| 2 | Terraform CLI | `terraform output -raw webapp_url` | CI/production with terraform installed |
| 3 | Azure CLI | `az webapp list --resource-group ...` | Production fallback |

In tests, priority 1 short-circuits immediately — no child process is spawned.

## Troubleshooting

### "Could not resolve web app URL"

The HTTP probe failed to resolve a URL through any of the three sources above.
In tests, this means `push_tf()` was not called (or was called with the wrong
FIFO order). Ensure `mock_tf_for_http(port)` is called before `execute_probes()`.

### Tests hang indefinitely

The `spawn_http_server()` thread blocks on `listener.accept()`. If
`execute_probes()` never sends a request (e.g., URL resolution failed), the
server thread waits forever. Fix the URL resolution first — see above.

### Mock queue ordering errors

`push_tf()` is FIFO. If you push `webapp_url` first and `resource_group_name`
second, `detect_resource_group()` will receive the URL string (wrong) and
`resolve_webapp_url()` will receive the resource group name (also wrong).
Always push `resource_group_name` first, then `webapp_url`.

### Thread-local isolation

Mock queues are thread-local (`thread_local!`). Tests running on different
threads cannot interfere with each other. However, Rust's test runner may reuse
threads, so always call `reset()` at the start of each test.
