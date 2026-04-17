# How-to: install a third-party scenario pack

Scenario packs let you bundle curated CWE collections — OWASP categories,
threat-actor TTPs, compliance baselines — and share them as a single YAML
file. Powderfinger auto-discovers installed packs from
`~/.powderfinger/packs/` at startup.

## 1. Get a pack YAML

Either author one yourself (see
[`../reference/scenario-pack-schema.md`](../reference/scenario-pack-schema.md))
or grab an example:

```bash
ls examples/packs/
# attack-emulation-apt29.yaml
```

## 2. Install

From a local path:

```bash
powderfinger scenario install ./examples/packs/attack-emulation-apt29.yaml
# ✓ installed pack 'attack-emulation-apt29' v1.0.0 → ~/.powderfinger/packs/attack-emulation-apt29.yaml
#   author: Powderfinger Community <packs@powderfinger.dev>
#   CWEs:   10
```

From a URL:

```bash
powderfinger scenario install https://example.com/packs/my-pack.yaml
```

The installer validates the schema before writing. Installs fail fast if:

- the YAML is malformed
- a required field is missing (`name`, `version`, `description`, `author`, `cwes`)
- `name` is not kebab-case or collides with a built-in pack
- `version` is not valid semver
- any CWE entry does not match `CWE-<digits>`

## 3. Inspect

```bash
powderfinger scenario list
powderfinger scenario info attack-emulation-apt29
```

`list` shows built-in and external packs in one table, tagged by origin.
`info` prints the full YAML contents including `setup_notes` and
`post_deploy_checks`.

## 4. Deploy

Once installed, a pack behaves like a built-in:

```bash
powderfinger scenario run attack-emulation-apt29 -o ./deploy
```

One Terraform subdirectory is written per CWE under
`./deploy/attack-emulation-apt29/<cwe-id>/`. CWEs without a terrain rule are
skipped with a warning rather than failing the whole pack.

## 5. Uninstall

```bash
powderfinger scenario uninstall attack-emulation-apt29
```

This removes the YAML from `~/.powderfinger/packs/` only — generated
Terraform under `./deploy/` is left untouched.

## Signature verification

The schema reserves a `signature` field. Today it is parsed but not enforced.
A future release will require Ed25519 signatures over the canonical YAML body
and distribute trusted keys via `~/.powderfinger/keys/`. Until then, review
pack YAML before installing.
