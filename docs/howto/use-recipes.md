# How to Use Recipe Workflows

Powderfinger uses YAML recipe workflows (amplihack-recipe-runner pattern) to orchestrate multi-step processes.

## List Available Recipes

```bash
powderfinger recipe list
```

## View a Recipe

```bash
powderfinger recipe show cwe-analysis
```

## Run a Recipe

```bash
powderfinger recipe run cwe-analysis
```

## Available Recipes

### Core Recipes

| Recipe | Purpose |
|--------|---------|
| `cwe-analysis` | Analyze a CWE and produce structured weakness data |
| `terrain-plan` | Generate Azure resource requirements for a CWE |
| `terraform-gen` | Generate HCL templates from terrain plans |
| `compose-deploy` | Compose and deploy a killchain |
| `master-workflow` | Full end-to-end pipeline |
| `gym-eval` | Run the detection gym and report results |
| `improvement-cycle` | Self-improvement loop with prompt proposals |
| `owasp-coverage` | OWASP benchmark coverage analysis |

### Investigation Recipes

| Recipe | Purpose |
|--------|---------|
| `investigate-pipeline` | Sequential investigation workflow |
| `investigate-debate` | Adversarial analysis with two opposing agents |
| `investigate-swarm` | Parallel multi-agent investigation |
| `investigate-hierarchical` | Lead agent + specialist delegation |
| `investigate-consensus` | Vote-based finding validation |

## Recipe YAML Format

Recipes are YAML files in `recipes/` with three step types:

```yaml
name: my-recipe
description: Example workflow
steps:
  - name: analyze
    type: bash
    command: "powderfinger analyze CWE-79"

  - name: generate
    type: agent
    agent: terraform-generator
    input: "Generate template for {{analyze.output}}"

  - name: validate
    type: recipe
    recipe: terraform-gen
```

### Step Types

- **bash**: Run a shell command
- **agent**: Invoke an investigation agent by name
- **recipe**: Run a sub-recipe

### Variable Expansion

Steps can reference outputs from previous steps using `{{step_name.output}}` or `{{step_name.variable}}` syntax.

## Agent Mappings

Investigation agents are mapped to CLI subcommands in `recipe_agents.rs`. The 9 investigation agents are:

| Agent | Role |
|-------|------|
| `posture-mapper` | Maps overall security posture |
| `iam-path-analyst` | Analyzes IAM privilege paths |
| `credential-chain-analyst` | Traces credential exposure chains |
| `misconfig-auditor` | Audits resource misconfigurations |
| `attack-path-synthesizer` | Synthesizes multi-step attack paths |
| `exploit-analyst` | Analyzes exploitability of findings |
| `defense-analyst` | Evaluates defensive coverage |
| `verdict-synthesizer` | Produces final investigation verdict |
| `remediation-advisor` | Generates fix recommendations |
