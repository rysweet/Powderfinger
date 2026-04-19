# Detection Validation Reference

The detection validation loop in `pf-validator` verifies that security tools actually detect deployed weaknesses. After deploying an intentionally vulnerable environment, the validator checks whether your security stack (Defender for Cloud, Sentinel, custom rules) raises alerts for the known-bad configuration.

## Overview

```mermaid
graph LR
    Deploy[Deploy CWE] --> Wait[Wait for Detection]
    Wait --> Check[Query Security Tools]
    Check --> Report[DetectionReport]
    Report -->|detected| Pass[✅ Tool Coverage]
    Report -->|not detected| Gap[❌ Detection Gap]
```

## Core Types

### `DetectionValidator`

Orchestrates the validation loop:

```rust
pub struct DetectionValidator {
    pub config: DetectionConfig,
}
```

### `DetectionConfig`

Configuration for the validation loop:

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `poll_interval_secs` | `u64` | `30` | Seconds between detection checks |
| `max_wait_secs` | `u64` | `600` | Maximum time to wait for detection |
| `tools` | `Vec<String>` | `["defender"]` | Security tools to query |

### `DetectionReport`

Results of a validation run:

| Field | Type | Description |
|-------|------|-------------|
| `cwe_id` | `String` | CWE that was deployed |
| `detected` | `bool` | Whether any tool detected the weakness |
| `tool_results` | `Vec<ToolResult>` | Per-tool detection status |
| `elapsed_secs` | `u64` | Time taken for detection (or timeout) |
| `detection_gap` | `Option<String>` | Description of the gap if not detected |

## Integration with the Gym

Detection validation feeds into gym levels D6–D7 (reference scenario validation):

1. Deploy a known-bad killchain (Nationfirst or Ridgeline)
2. Run the detection validator against the deployed resources
3. Check which CWEs were detected by which tools
4. Score: percentage of deployed CWEs detected

## CLI Usage

Detection validation runs as part of `powderfinger validate` when security tool credentials are available:

```bash
# Validate deployed weaknesses are detected
powderfinger validate ./deploy --all

# The validation report includes detection coverage
cat ./deploy/validation-report.json | jq '.detection'
```

## Programmatic Access

```rust
use pf_validator::{DetectionValidator, DetectionConfig};

let config = DetectionConfig::default();
let validator = DetectionValidator::new(config);
let report = validator.validate(&deployed_cwes).await?;
println!("Detection rate: {:.0}%", report.detection_rate() * 100.0);
```

## See Also

- [How-To: Testing Exploit Executor](../howto/testing-exploit-executor.md) for validator test patterns
- [Concept: Gym Levels](../concepts/gym-levels.md) for how detection validation feeds the gym
- [Crate Reference — pf-validator](crates.md#pf-validator) for the crate API
