# Examples

This directory contains runnable examples and reference configurations for Powderfinger.

## Contents

### `watch.yaml`

Configuration file for `powderfinger investigate watch --config examples/watch.yaml`.
Defines which Azure Activity Log operations trigger automatic investigations,
along with pattern selection and output settings.

```bash
powderfinger investigate watch --config examples/watch.yaml
```

See [Event-Driven Investigation](../docs/howto/event-driven-investigation.md).

### `shift-left/`

Reference Bicep deployment for the deploy-time shift-left webhook
(`powderfinger serve`). Provisions a Function App with managed identity,
Event Grid system topic, and Application Insights.

- `main.bicep` — root deployment template
- `modules/` — modular Bicep components

See [Deploy-Time Shift-Left](../docs/howto/shift-left-deploy-time.md).

### `packs/`

Installable scenario packs for use with `powderfinger scenario install`.

- **`attack-emulation-apt29.yaml`** — APT29-style attack emulation pack covering
  credential access, lateral movement, and data exfiltration CWEs.

```bash
powderfinger scenario install examples/packs/attack-emulation-apt29.yaml
powderfinger scenario info attack-emulation-apt29
```

See [Install a Scenario Pack](../docs/howto/install-scenario-pack.md).

## New Output Examples

After running an investigation, Powderfinger produces several output files. Here are the commands that generate them:

```bash
# Standard investigation → JSON + Markdown + SARIF output
powderfinger investigate run <TENANT_ID> --pattern pipeline -o ./results

# Interactive SARIF dashboard (single HTML file)
powderfinger report dashboard ./results/findings.sarif -o dashboard.html --open

# Attack path graph (DOT → PNG)
powderfinger report attack-paths CWE-532 CWE-522 CWE-269 --format dot \
  | dot -Tpng -o attack-paths.png

# Compliance posture report
powderfinger report compliance ./results/findings.sarif -o compliance.html --open

# Continuous validation with delta reports
powderfinger watch <TENANT_ID> --once --pattern swarm -o ./watch-results
```

See the [CLI Reference](../docs/reference/cli.md) for all commands and options.
