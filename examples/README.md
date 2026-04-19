# Examples

## `watch.yaml`

Configuration file for `powderfinger investigate watch`. Defines which Azure
Activity Log operations trigger automatic investigations, along with pattern
selection and output settings.

```bash
powderfinger investigate watch --config examples/watch.yaml
```

See [Event-Driven Investigation](../docs/howto/event-driven-investigation.md).

## `shift-left/`

Reference Bicep deployment for the deploy-time shift-left webhook
(`powderfinger serve`). Contains `main.bicep` and supporting modules that
provision a Function App with managed identity, Event Grid system topic, and
Application Insights.

See [Deploy-Time Shift-Left](../docs/howto/shift-left-deploy-time.md).

## `packs/`

Installable scenario packs for use with `powderfinger scenario install`.

- **`attack-emulation-apt29.yaml`** — APT29-style attack emulation pack covering
  credential access, lateral movement, and data exfiltration CWEs.

```bash
powderfinger scenario install examples/packs/attack-emulation-apt29.yaml
powderfinger scenario info attack-emulation-apt29
```

See [Install a Scenario Pack](../docs/howto/install-scenario-pack.md).
