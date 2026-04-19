# Agent Reference

Powderfinger uses 29 agent definitions. Each agent is a markdown file in `agents/` with a system prompt, capabilities, and interaction patterns.

## Core Agents (17)

These agents handle killchain generation and evaluation:

| Agent | Purpose |
|-------|---------|
| `cwe-analyst` | Analyze CWE descriptions and extract weakness metadata |
| `terrain-planner` | Map weaknesses to cloud resource requirements |
| `terraform-generator` | Generate HCL templates from terrain plans |
| `killchain-composer` | Compose individual templates into multi-step chains |
| `deployer` | Orchestrate Terraform deployment to cloud providers |
| `exploit-prober` | Design and run exploit validation probes |
| `detection-scorer` | Score detection quality against ground truth |
| `owasp-mapper` | Map CWEs to OWASP categories and benchmarks |
| `scenario-resolver` | Parse natural language attack descriptions |
| `severity-assessor` | Assign accurate severity to findings |
| `connection-mapper` | Identify step connections between weaknesses |
| `resource-optimizer` | Deduplicate and optimize resource plans |
| `feedback-analyst` | Analyze validation feedback for improvements |
| `prompt-improver` | Generate improved agent prompts from failures |
| `gym-evaluator` | Evaluate detection across gym levels |
| `regression-tracker` | Track quality regression over time |
| `benchmark-runner` | Execute OWASP benchmark test suites |

## Investigation Agents (12)

These agents handle cloud account investigation (Azure, AWS, GCP):

| Agent | Purpose |
|-------|---------|
| `posture-mapper` | Map overall cloud security posture, enumerate resources and configurations |
| `iam-path-analyst` | Analyze IAM privilege escalation paths, role assignments, and permission chains |
| `credential-chain-analyst` | Trace credential exposure chains across secret stores, configs, and deployments |
| `misconfig-auditor` | Audit resource misconfigurations against CWE patterns |
| `attack-path-synthesizer` | Synthesize multi-step attack paths from individual findings |
| `exploit-analyst` | Analyze exploitability and real-world risk of discovered weaknesses |
| `defense-analyst` | Evaluate defensive coverage: firewalls, WAF, cloud security services, logging |
| `verdict-synthesizer` | Produce final investigation verdict from all agent inputs |
| `remediation-advisor` | Generate prioritized fix recommendations with implementation guidance |
| `tenant-scanner` | Static property-based scanning of cloud resources against 80 CWE rules |
| `network-exposure-mapper` | Map network attack surface: public IPs, open ports, missing firewall rules |
| `secrets-auditor` | Detect exposed secrets, weak secret store configs, credential leakage |

## Agent Card Format

Each agent is defined as a markdown file with YAML frontmatter:

```markdown
---
name: misconfig-auditor
version: 1.0.0
role: specialist
skills:
  - azure-resource-analysis
  - cwe-pattern-matching
  - configuration-auditing
tools:
  - az-resource-list
  - az-policy-list
---

# Misconfig Auditor

You are a cloud misconfiguration auditing specialist...

## Capabilities

- Audit cloud resources against CWE misconfiguration patterns
- Check firewall rules, storage permissions, encryption settings
- Map findings to specific CWE IDs with evidence

## Interaction Pattern

1. Receive resource inventory from posture-mapper
2. Check each resource against CWE rule catalog
3. Produce structured findings with severity and evidence
4. Hand off to attack-path-synthesizer for chain analysis
```

## Workflow Patterns

Agents are organized into workflows via [recipe definitions](../howto/use-recipes.md):

### Pipeline Pattern
```
posture-mapper → iam-path-analyst → credential-chain-analyst
    → misconfig-auditor → attack-path-synthesizer → remediation-advisor
```

### Debate Pattern
```
exploit-analyst ←→ defense-analyst → verdict-synthesizer
```

### Swarm Pattern
```
All specialists run in parallel → verdict-synthesizer merges findings
```
