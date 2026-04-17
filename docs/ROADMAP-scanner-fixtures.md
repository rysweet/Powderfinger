# Scanner Fixture Roadmap

Tracks follow-up work on golden fixtures for `crates/pf-investigate/src/scanner_rules_gap{1..6}.rs`.

## Current status

- **134 / 134 rules** have both `positive.json` and `negative.json` fixtures under
  `crates/pf-investigate/tests/fixtures/<CWE-ID>/`.
- All fixtures pass the `scanner_fixtures` integration test — positive fixtures
  are flagged by the real `StaticScanner`, negative fixtures are not.
- Fixtures were bulk-generated from rule definitions via
  `pf_investigate::fixture_gen::template_fixtures`.

## Follow-up: fixture enrichment

The initial batch is **minimal** — each fixture contains only the single
property the rule inspects. Humans should enrich fixtures over time to:

1. Include realistic neighbour properties (e.g. a `web_app` with TLS, auth,
   and diagnostic settings) so a positive fixture triggers the target CWE
   *and nothing else unrelated*.
2. Add multi-resource `ResourceSet`-style fixtures for rules whose real-world
   trigger depends on cross-resource context (e.g. network → key vault).
3. Include provenance comments (CWE description, Azure docs URL) either as
   sidecar `.md` files or within JSON metadata fields.

## Regenerating templates

```bash
PF_WRITE_FIXTURES=1 cargo test -p pf-investigate --test scanner_fixtures
```

Existing files are never overwritten. Delete a fixture directory to
force regeneration from the template.

## Unsupported check variants

`fixture_gen::template_fixtures` currently only synthesises
`PropertyCheck::Equals` fixtures — this covers 100 % of `gap{1..6}` rules
today. If future gap rules introduce `MinNumeric`, `MustExist`,
`CredentialPattern`, or `Custom` variants, extend the generator before
running it.
