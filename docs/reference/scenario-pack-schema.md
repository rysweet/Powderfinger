# Scenario Pack Schema

A **scenario pack** is a YAML document declaring a curated, reusable
collection of CWEs that Powderfinger can deploy as a single killchain
fixture. Third-party packs live in `~/.powderfinger/packs/` and are
merged with the built-in packs (`owasp-top10`, `nist-800-53`,
`cis-benchmarks`) at CLI startup.

## File layout

- One pack per YAML file.
- File extension: `.yaml` or `.yml`.
- Location for installed packs: `~/.powderfinger/packs/<name>.yaml`.
- The file stem does **not** have to match `name`; lookup is by the
  `name` field inside the document.

## Required fields

| Field         | Type            | Constraints                                                                 |
|---------------|-----------------|-----------------------------------------------------------------------------|
| `name`        | string          | Kebab-case, matches `^[a-z0-9]+(-[a-z0-9]+)*$`. Unique across all packs.    |
| `version`     | string          | Semver, matches `^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.\-]+)?$` (e.g. `1.2.3`).   |
| `description` | string          | Non-empty, one-line summary.                                                |
| `author`      | string          | Non-empty. Free-form (name, handle, or email).                              |
| `cwes`        | list of string  | At least one entry. Each entry matches `^CWE-\d+$`.                         |

## Optional fields

| Field                | Type           | Purpose                                                                      |
|----------------------|----------------|------------------------------------------------------------------------------|
| `setup_notes`        | string         | Operator guidance: prerequisites, tenancy, environment variables.            |
| `post_deploy_checks` | list of string | Human-readable or scriptable checks to run after `scenario deploy`.          |
| `signature`          | string         | Reserved. Base64 signature over the canonical YAML body. Ignored today.      |

## Validation

Packs are validated on `scenario install`, on `scenario info`, and when
loaded at startup. A pack is **rejected** if any of the following hold:

1. The file is not valid UTF-8 YAML.
2. A required field is missing or empty.
3. `name` is not kebab-case.
4. `version` is not valid semver.
5. Any entry in `cwes` does not match `CWE-<digits>`.
6. `name` collides with another installed pack **or** a built-in pack
   (install aborts with an error).

Invalid external packs are skipped at startup with a `tracing::warn!`;
they do not prevent the CLI from running.

## Signature hook

The `signature` field is parsed but not enforced. A future release will
require Ed25519 signatures over the canonical YAML body
(`name | version | cwes` in sorted order) and distribute public keys via
`~/.powderfinger/keys/`.

## Example

```yaml
name: attack-emulation-apt29
version: 1.0.0
description: APT29 (Cozy Bear) TTP-aligned CWE pack
author: Powderfinger Community <packs@powderfinger.dev>
cwes:
  - CWE-287
  - CWE-522
  - CWE-798
setup_notes: |
  Requires an Azure AD tenant with at least one service principal.
post_deploy_checks:
  - "az ad sp list --filter \"displayName eq 'pf-apt29'\""
  - "terraform output -raw tenant_id"
```

## Related docs

- [`docs/howto/install-scenario-pack.md`](../howto/install-scenario-pack.md) — install/uninstall walkthrough.
- [`docs/reference/cli.md#scenario`](./cli.md#scenario) — `scenario install|uninstall|info` CLI reference.
