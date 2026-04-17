# Deploy-Time Shift-Left

Run the Powderfinger static scanner **at the moment Azure resources are
provisioned** and publish findings as Microsoft Defender for Cloud custom
assessments — without waiting for the next nightly investigation.

The shift-left server subscribes to Azure Event Grid system topic events for
the subscription, scans every successfully-written resource via ARM, and
PUTs results to `Microsoft.Security/assessments` so they appear in the
Defender for Cloud portal alongside built-in recommendations.

```mermaid
flowchart LR
  ARM[Azure Resource Manager] -- ResourceWriteSuccess --> EG[Event Grid<br/>System Topic]
  EG -- webhook --> SVC[powderfinger serve<br/>Function App]
  SVC -- GET resource --> ARM
  SVC -- PUT assessment --> MDC[Defender for Cloud]
  SVC -- OTel --> AI[App Insights]
```

## Prerequisites

| Item | Version / value |
| --- | --- |
| Azure subscription | Owner or User Access Administrator (for role assignments) |
| Azure CLI | ≥ 2.55 |
| Bicep CLI | ≥ 0.24 (bundled with `az`) |
| Defender for Cloud | Enabled on the target subscription |
| Container image | `ghcr.io/microsoft/powderfinger:latest` (or your own) |

```bash
az login
az account set --subscription <SUBSCRIPTION_ID>
```

## 1. Deploy the infrastructure

The reference template `examples/shift-left/main.bicep` provisions:

- **Function App** (Linux Consumption, container image, port 8080)
- **System-assigned managed identity** with subscription-scope `Reader` and
  `Microsoft.Security/assessments/write`
- **Application Insights** for traces and metrics
- **Event Grid system topic** on the subscription (`Microsoft.Resources.Subscriptions`)
- **Event subscription** filtered to `Microsoft.Resources.ResourceWriteSuccess`,
  webhook → `https://<func>.azurewebsites.net/events`

```bash
az deployment sub create \
  --location eastus \
  --template-file examples/shift-left/main.bicep \
  --parameters namePrefix=pfshiftleft \
               subscriptionId=$(az account show --query id -o tsv)
```

Parameters:

| Name | Default | Description |
| --- | --- | --- |
| `location` | _(required)_ | Region for resources |
| `namePrefix` | `pfshiftleft` | Lowercase prefix (≤ 12 chars) |
| `containerImage` | `ghcr.io/microsoft/powderfinger:latest` | Image to run |
| `subscriptionId` | _(required)_ | Subscription Event Grid is bound to |

Deployment takes ~3 minutes. Note the outputs:

```
functionAppName     = pfshiftleft-fn-xxxx
webhookUrl          = https://pfshiftleft-fn-xxxx.azurewebsites.net/events
appInsightsName     = pfshiftleft-ai-xxxx
```

The Event Grid → Function webhook is validated automatically (the server
implements both the CloudEvents 1.0 `OPTIONS WebHook-Request-Origin`
handshake **and** the legacy
`Microsoft.EventGrid.SubscriptionValidationEvent` POST handshake).

## 2. Run locally (optional)

For development you can run the same server outside Azure:

```bash
powderfinger serve \
  --bind 0.0.0.0:8080 \
  --subscription $(az account show --query id -o tsv)
```

Optional flags (each also accepts the equivalent `PF_*` env var):

| Flag | Env | Default |
| --- | --- | --- |
| `--arm-endpoint` | `PF_ARM_ENDPOINT` | `https://management.azure.com` |
| `--assessments-api-version` | `PF_ASSESSMENTS_API_VERSION` | `2021-06-01` |
| `--dry-run` | `PF_DRY_RUN` | `false` (logs assessment payload instead of calling Defender) |

Authentication chain (no flags required):

1. **Managed identity** via IMDS (`http://169.254.169.254/metadata/identity/oauth2/token`)
2. Fallback to **`az account get-access-token`** (uses your local `az login`)

Tokens are cached per ARM audience and refreshed 60 s before expiry.

## 3. Smoke-test with a fixture event

Each fixture under `crates/pf-shift-left/tests/fixtures/eventgrid/` mirrors
the real CloudEvents 1.0 envelope Event Grid delivers:

```bash
curl -s -X POST http://localhost:8080/events \
  -H 'Content-Type: application/cloudevents-batch+json' \
  --data-binary @crates/pf-shift-left/tests/fixtures/eventgrid/write_storage.json
```

Expected response:

```json
{"accepted": 1}
```

Server log (one line per stage):

```
INFO eventgrid: received type=Microsoft.Resources.ResourceWriteSuccess uri=/subscriptions/.../storageAccounts/pfdemo
INFO arm: GET /subscriptions/.../storageAccounts/pfdemo?api-version=<provider-default> -> 200
INFO scan: 2 findings (CWE-319, CWE-732)
INFO defender: PUT assessments/pf-7a3f...e91 -> 200
INFO defender: PUT assessments/pf-bc40...22a -> 200
```

The validation handshake fixture:

```bash
curl -s -X POST http://localhost:8080/events \
  -H 'Content-Type: application/json' \
  --data-binary @crates/pf-shift-left/tests/fixtures/eventgrid/validation.json
# -> {"validationResponse":"5b1f0a0e-..."} 
```

## 4. View findings in Defender for Cloud

Open **Microsoft Defender for Cloud → Recommendations** and filter by
display name prefix `[Powderfinger]` (or look at the resource's
*Recommendations* blade directly). Each finding appears as a custom
assessment named `[Powderfinger] <finding title>`, with severity-derived
health status. The `additionalData.agent` field is set to
`powderfinger-shift-left` for programmatic filtering via the
`Microsoft.Security/assessments` API.

| Powderfinger severity | Defender `status.code` |
| --- | --- |
| `Critical`, `High`, `Medium`, `Low` | `Unhealthy` |
| `Info` | `Healthy` |

Assessment IDs are deterministic (`UUIDv5(resourceUri \| cwe_id)`), so
re-receiving the same event for the same resource updates the existing
assessment instead of creating duplicates.

## 5. Endpoints

| Path | Method | Purpose |
| --- | --- | --- |
| `/events` | `POST` | Receive Event Grid CloudEvents batch |
| `/events` | `OPTIONS` | CloudEvents 1.0 webhook origin handshake |
| `/healthz` | `GET` | Liveness probe (returns `OK`) |
| `/metrics` | `GET` | Prometheus exposition |

### Metrics

```
pf_shift_left_events_received_total{type="Microsoft.Resources.ResourceWriteSuccess"} 42
pf_shift_left_events_processed_total 42
pf_shift_left_findings_total{severity="High"} 7
pf_shift_left_assessments_published_total{result="ok"} 38
pf_shift_left_assessments_published_total{result="error"} 4
pf_shift_left_errors_total{stage="arm"} 1
pf_shift_left_arm_latency_seconds_bucket{le="0.5"} 36
```

These flow into Application Insights via the Azure Monitor OpenTelemetry
collector when the Function App is bound to the App Insights resource
created by the Bicep template.

## 6. Configuration reference

| Flag | Env | Default | Notes |
| --- | --- | --- | --- |
| `--bind` | `PF_BIND` | _(required)_ | `host:port`, e.g. `0.0.0.0:8080` |
| `--subscription` | `PF_SUBSCRIPTION` | _(required)_ | Subscription ID the server is scoped to |
| `--arm-endpoint` | `PF_ARM_ENDPOINT` | `https://management.azure.com` | Override for sovereign clouds |
| `--assessments-api-version` | `PF_ASSESSMENTS_API_VERSION` | `2021-06-01` | Defender assessments API version |
| `--dry-run` | `PF_DRY_RUN` | `false` | Log assessment payloads instead of PUT-ing them |
| _(n/a)_ | `RUST_LOG` | `info` | Standard `tracing` filter |

## 7. Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| `401 Unauthorized` on ARM GET | Managed identity missing `Reader` | Re-deploy Bicep, or assign `Reader` at subscription scope |
| `403 Forbidden` on Defender PUT | Missing `Microsoft.Security/assessments/write` | Assign **Security Admin** (or a custom role with that action) to the MI |
| Event Grid subscription stuck in **Validation** | Webhook unreachable / TLS error | Check Function App is running, hit `/healthz` from outside |
| `validationResponse` empty | Body wasn't recognized as validation event | Confirm `Content-Type: application/json` and `eventType` field |
| No findings appearing | Resource type not yet covered by the scanner | See [scanner coverage](../reference/scanner-metrics.md) |
| Duplicate assessments | Should never happen — IDs are deterministic | File an issue; include `resourceUri` and CWE ID |

### Inspect what the server would PUT

Run with `--dry-run` (or `PF_DRY_RUN=1`) to log the assessment payload
instead of calling Defender — handy for previewing in non-prod
subscriptions.

## 8. Out of scope

The shift-left server only **publishes** findings; it does not run the
agentic deep-dive or remediation loop. Pair it with the nightly
[Investigate a Tenant](investigate-tenant.md) workflow for full coverage,
and with the [Remediation Verification Loop](remediation-verify.md) to
close findings back into Terraform.

## See also

- [Investigate a Tenant](investigate-tenant.md)
- [Event-Driven Investigation (watch)](event-driven-investigation.md)
- [Scanner Metrics](../reference/scanner-metrics.md)
- [CLI Reference](../reference/cli.md)
