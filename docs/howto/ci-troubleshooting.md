# CI troubleshooting

This guide explains the CI layout introduced by the ws10 hardening pass and
how to debug failures quickly.

## Workflow layout

`.github/workflows/ci.yml` defines three job groups:

| Job | What it does | Fails when |
| --- | --- | --- |
| `build-test (<crate>)` | Matrix job — runs `cargo build -p <crate>` and `cargo test -p <crate>` for each workspace crate in parallel. | A single crate fails to compile or its unit/integration tests fail. |
| `workspace-lint` | `cargo fmt --check`, `cargo clippy --workspace --all-targets -D warnings`, and the `< 400` line module-size check. | Format drift, new clippy warnings, or a Rust module exceeding 400 lines. |
| `integration` | Installs Terraform, runs `powderfinger pipeline`/`scenario` + `terraform validate`, and executes the D1–D15 gym + investigation suites. Gated on `build-test` + `workspace-lint` succeeding. | Generated templates fail `terraform validate`, or the gym/investigation regression suites fail. |

### Why per-crate matrix?

- **Parallel wall-clock.** 16 matrix cells run concurrently on separate
  runners; total wall-clock is bounded by the slowest crate, not the
  workspace sum.
- **Disk headroom.** Each runner only compiles one crate's dependency
  graph, so `target/` stays small and the "no space left on device"
  failures go away.
- **Precise signal.** A failure tells you exactly which crate broke.

## Disk-space hardening

Every job starts with a `Reclaim runner disk space` step:

```bash
sudo rm -rf /usr/share/dotnet /opt/ghc /usr/local/share/boost /opt/hostedtoolcache
sudo apt-get clean
```

This reclaims roughly 30 GB from the `ubuntu-latest` image — more than
enough to absorb `target/` plus the cargo registry. `df -h /` is printed
before and after so regressions are visible in logs.

If you see `no space left on device` in a new job, check:

1. The cleanup step ran (search the log for `after cleanup`).
2. Nothing in the job is writing multi-GB artefacts to `/`.
3. The job isn't building the whole workspace by accident (use
   `cargo build -p <crate>`, not `cargo build`).

## sccache

Compilation is wrapped with
[`mozilla-actions/sccache-action`](https://github.com/Mozilla-Actions/sccache-action).
The workflow sets:

```yaml
env:
  RUSTC_WRAPPER: sccache
  SCCACHE_GHA_ENABLED: "true"
```

which stores objects in the GitHub Actions cache backend (`gha`). Each
matrix cell shares the sccache namespace, so a cache hit in one crate
benefits others that depend on the same upstream.

The cargo registry cache key includes both the `Cargo.lock` hash and the
per-crate `Cargo.toml` hash:

```
cargo-registry-${{ runner.os }}-${{ matrix.crate }}-${{ hashFiles('**/Cargo.lock') }}-${{ hashFiles(format('crates/{0}/**/Cargo.toml', matrix.crate)) }}
```

so bumping a transitive dep invalidates the registry cache but leaves
sccache's compile cache intact.

`sccache --show-stats` is printed at the end of each job; a healthy run
shows > 50% hit rate on non-dep-churn PRs.

## Debugging a failing matrix cell

1. **Open the failing job.** In the GitHub Actions run, click
   `build-test (<crate-name>)` — the crate is in the title.
2. **Reproduce locally** with the exact command:
   ```bash
   cargo build -p <crate>
   cargo test -p <crate>
   ```
3. **Check for cross-crate regressions.** If one crate fails and
   everything else is green, the bug is local to that crate or its
   direct deps. If many cells fail in the same way, it's a workspace
   issue — rerun `workspace-lint` locally with
   `cargo clippy --workspace -- -D warnings`.
4. **sccache cache poisoning** is rare but possible. Force a clean run
   by bumping the cache key prefix (append `-v2` to the `key:` lines)
   or by deleting the cache from the repo's Actions → Caches UI.
5. **Disk exhaustion** should be impossible after the cleanup step. If
   it recurs, capture `df -h /` output from the failing step and open
   an issue — it likely means a new runner image ships extra tooling
   under `/usr/share` or `/opt` that we need to delete.

## Debugging `workspace-lint`

- `cargo fmt --all -- --check` failure → run `cargo fmt --all` locally
  and commit.
- `cargo clippy` failure → run the same command locally; fix the lint
  or add a scoped `#[allow]` with a comment explaining why.
- Module-size failure → the step prints the oversized file path. Split
  the module; target ≤ 400 lines per `.rs` file.

## Debugging `integration`

This job only runs if all `build-test` cells and `workspace-lint`
succeed. If it fails:

- **Terraform validate errors** point at template generation bugs in
  `pf-terraform` / `pf-composer`. Reproduce with:
  ```bash
  cargo run --bin powderfinger -- pipeline all --output-dir ./pf-ci-deploy
  (cd pf-ci-deploy/S01 && terraform init && terraform validate)
  ```
- **Gym regressions** — run the exact level locally:
  ```bash
  cargo run --bin powderfinger -- gym level 11
  ```
- **Investigation E2E** is marked `continue-on-error` and will not fail
  the job; treat its output as advisory.

## Expected wall-clock

After the hardening pass, a fresh-cache run should complete in roughly
5 minutes wall-clock: the slowest `build-test` cell plus
`workspace-lint` run in parallel (~4–5 min), followed by `integration`
(~2–3 min) gated on their success. Warm-cache PR runs should finish in
2–3 minutes.
