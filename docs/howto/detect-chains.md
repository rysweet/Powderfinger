# Detect Killchains in Investigation Findings

The `powderfinger investigate chains` command correlates individual findings
from a completed investigation run into known multi-step **killchains**. It
uses the chain detector in [`pf_investigate::chain_detector`] to sliding-
window-match findings against a catalog of CWE signatures, reporting both
full and partial matches with % completeness.

Built-in signatures cover:

| ID                                 | What it detects                                     |
| ---------------------------------- | --------------------------------------------------- |
| `nationfirst`                      | Identity / M365 mailbox exfiltration chain          |
| `ridgeline`                        | Azure compute → identity → storage pivot            |
| `owasp-auth-bypass-to-data-exfil`  | Auth bypass → IDOR → sensitive data exposure        |
| `owasp-ssrf-to-cloud-takeover`     | SSRF → IMDS credential theft → privilege abuse      |
| `owasp-deserialization-to-rce`     | Unsafe deserialization → RCE → persistence          |

## Prerequisites

You must already have a run directory from a prior
`powderfinger investigate run`. The command loads findings from, in order:

1. `<run-dir>/findings.json` — a bare `Vec<Finding>` array.
2. `<run-dir>/investigation-report.json` — extracts the `findings[]` array.

## Basic usage

Table output (default):

```bash
powderfinger investigate chains ./investigate
```

```
Detected Killchains
  Findings analyzed: 12
  Signatures matched: 2

  SIGNATURE                                MATCH%  STATUS    STEPS
  ------------------------------------------------------------------------------
  OWASP: Auth Bypass → IDOR → Sensi…         100%  FULL      CWE-287 → CWE-639 → CWE-200
      findings: f-auth-01 → f-idor-03 → f-exfil-04
  Ridgeline: Compute → Identity → S…          50%  PARTIAL   CWE-918 → CWE-798
      findings: f-ssrf-02 → f-imds-06
```

JSON output (suitable for piping into `jq` or CI):

```bash
powderfinger investigate chains ./investigate --format json
```

```json
{
  "run_dir": "./investigate",
  "findings_count": 12,
  "chains": [
    {
      "signature_id": "owasp-auth-bypass-to-data-exfil",
      "signature_name": "OWASP: Auth Bypass → IDOR → Sensitive Data Exfiltration",
      "matched_cwes": ["CWE-287", "CWE-639", "CWE-200"],
      "matched_finding_ids": ["f-auth-01", "f-idor-03", "f-exfil-04"],
      "completeness": 1.0,
      "full": true
    }
  ]
}
```

## How matching works

For each signature `S` with ordered CWE sequence `[c1, c2, …, cn]`:

1. Walk through `findings` in their given order (expected to be sorted by
   discovery timestamp).
2. Maintain a cursor `i` into the signature's sequence. When a finding's
   normalized CWE equals `ci`, record it and advance the cursor.
3. After the scan, if `i ≥ S.min_matches`, emit a `ChainMatch` with
   `completeness = i / n` and `full = (i == n)`.

CWE identifiers are normalized so that `89`, `cwe-89`, `CWE-089`, and
`CWE-89` all compare equal.

Because the walk is left-to-right, findings in reverse order will **not**
produce a match — a chain signature is an _ordered_ hypothesis.

## Custom signatures

`ChainSignature` is public; you can construct additional signatures in
Rust code:

```rust
use pf_investigate::chain_detector::{ChainSignature, detect_chains};

let sigs = vec![ChainSignature::new(
    "custom-lateral-move",
    "Custom: Storage → KV → Compute Lateral",
    vec!["CWE-732", "CWE-522", "CWE-284"],
    2,
)];
let matches = detect_chains(&findings, &sigs);
```

## SARIF / HTML integration

The functions [`pf_investigate::report_formats::to_sarif_string_with_chains`]
and [`pf_investigate::report_formats::to_html_with_chains`] produce the same
SARIF / HTML reports as the standalone `to_sarif_string` / `to_html` helpers
but with a **Detected Killchains** section:

* **SARIF** — chain matches are attached as
  `runs[0].properties.killchains = [...]`, so SARIF-aware viewers can surface
  them without breaking schema compatibility.
* **HTML** — a new `<section>` is injected between the severity summary and
  the per-resource findings list, with completeness % and the matched CWE
  chain rendered inline.

## Exit codes

| Code | Meaning                                                    |
| ---- | ---------------------------------------------------------- |
| 0    | Command completed. Zero or more chains may have matched.   |
| ≠0   | Run directory missing / unparseable, or bad `--format`.    |

A run with zero chain matches still returns `0`; use `--format json` and
inspect `chains.length` if you need to fail CI on missing killchains.
