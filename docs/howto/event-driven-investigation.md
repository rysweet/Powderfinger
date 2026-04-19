# Event-Driven Investigation

Run investigations automatically in response to Azure Activity Log events.

`powderfinger investigate watch` polls the Azure Activity Log for operations
that match rules you define, and for every match it spawns
`powderfinger investigate run` with an investigation pattern you choose. Use
it to build reflex loops like "every time a Key Vault secret is fetched, run
the `kv-exfil-debate` investigation against the tenant".

## Quick start

1. Copy `examples/watch.yaml` and adjust `subscription` / `tenant`:

   ```bash
   cp examples/watch.yaml watch.yaml
   ```

2. Log in with the Azure CLI:

   ```bash
   az login --tenant <tenant-id>
   ```

3. Run the watcher:

   ```bash
   powderfinger investigate watch --config watch.yaml
   ```

   For a smoke test that exits after the first dispatch (handy in CI):

   ```bash
   powderfinger investigate watch --config watch.yaml --once
   ```

## Config reference

```yaml
subscription: <azure subscription id>
tenant: <azure tenant id>
poll_interval_seconds: 30        # optional, default 30

patterns:
  - name: key-vault-access-anomaly                 # free-form label
    activity_log_query: >-                         # az --filter expression
      OperationName eq 'Microsoft.KeyVault/vaults/secrets/getSecret/action'
    investigation_pattern: kv-exfil-debate         # pf-workflow pattern name
```

`activity_log_query` is passed verbatim to
`az monitor activity-log list --filter …`, so any expression accepted there
works.

`investigation_pattern` must be a pattern understood by
`powderfinger investigate run --pattern`. See `powderfinger investigate
patterns` for the live list.

## Execution model

The watcher is factored as:

* **Activity Log source** — trait `ActivityLogSource` in `pf-watcher::az`.
* **Dispatcher** — trait `Dispatcher` in `pf-watcher::dispatch`.
* **Watcher loop** — `pf-watcher::watcher::Watcher`.

### Activity Log source

Two implementations ship today:

| Source           | When used                                                                 |
| ---------------- | ------------------------------------------------------------------------- |
| `AzCliSource`    | **Default.** Shells out to `az monitor activity-log list --output json`.  |
| `StaticSource`   | Test fixtures and deterministic `--once` smoke runs.                      |

**Why `az` shell-out, not the Azure SDK?** The Rust Azure SDK crates
(`azure_core`, `azure_identity`, `azure_mgmt_monitor`) are not currently
vendored in the Powderfinger workspace. When they are, add an
`AzureSdkSource` implementation of `ActivityLogSource` — the watcher loop
depends only on the trait and needs no changes.

### Dispatcher

`ProcessDispatcher` (the default) spawns
`powderfinger investigate run <tenant> --pattern <investigation_pattern>
--subscription <subscription>` via `tokio::process::Command`. Tests use
`RecordingDispatcher`, which captures call arguments in memory.

### Deduplication

The watcher keeps a bounded in-memory set of Activity Log `correlationId`s it
has already dispatched on, so replayed events within a single process do
not trigger duplicate investigations. Each trigger pattern also tracks the
timestamp of the newest event it observed, which is passed back to the
source as `--start-time` on the next poll.

## Failure handling

* If `az` is missing from `$PATH`, you get a clear
  `az CLI not available` error on the first poll.
* If a single investigation dispatch fails, the watcher logs a warning and
  continues — one bad pattern doesn't stop the loop.
* If the source returns a non-fatal error, `run` logs and retries after
  `poll_interval_seconds`.

## Seeing it in action

```bash
cargo test -p pf-watcher
```

runs the unit tests plus `tests/watch.rs`, which replays a fixture JSON
blob resembling real `az monitor activity-log list` output through the
watcher and asserts the correct investigations are dispatched.

## See also

- [Continuous Validation](continuous-validation.md) — schedule-driven re-investigation with snapshot diffing (complementary to event-driven)
