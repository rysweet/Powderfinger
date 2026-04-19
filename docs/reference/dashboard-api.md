# Dashboard REST API Reference

The findings dashboard exposes a REST API at `http://127.0.0.1:8480/api/`.
All endpoints return JSON unless otherwise noted.

## Authentication

When the dashboard is started with `--token`, all API requests require:

```
Authorization: Bearer <token>
```

Unauthenticated requests receive `401 Unauthorized`.

## Endpoints

### GET /api/scans

List all imported SARIF scans.

**Response:**

```json
{
  "scans": [
    {
      "id": 1,
      "label": "prod-scan-2026-04",
      "imported_at": "2026-04-18T12:00:00Z",
      "finding_count": 47,
      "critical": 3,
      "high": 12,
      "medium": 22,
      "low": 10,
      "source_file": "findings.sarif"
    }
  ]
}
```

---

### GET /api/scans/:id

Get metadata for a specific scan.

**Parameters:**

| Name | Type | Description |
|------|------|-------------|
| `id` | path | Scan ID (integer) |

**Response:** Single scan object (same schema as list item).

**Errors:** `404` if scan ID not found.

---

### GET /api/scans/:id/findings

Get all findings for a scan.

**Parameters:**

| Name | Type | Description |
|------|------|-------------|
| `id` | path | Scan ID |
| `severity` | query | Filter: `critical`, `high`, `medium`, `low` |
| `cwe` | query | Filter by CWE ID (e.g., `CWE-79`) |
| `limit` | query | Max results (default: 500, max: 5000) |
| `offset` | query | Pagination offset (default: 0) |

**Response:**

```json
{
  "findings": [
    {
      "id": "f-rbac-01",
      "cwe_id": "CWE-269",
      "severity": "high",
      "resource": "rg-prod/vm-web-01",
      "message": "Excessive RBAC permissions on virtual machine",
      "attack_techniques": [
        {
          "technique_id": "T1068",
          "name": "Exploitation for Privilege Escalation",
          "tactic": "Privilege Escalation"
        }
      ],
      "compliance": {
        "nist-800-53": {
          "controls": ["AC-6"],
          "version": "rev5"
        },
        "cis-azure": {
          "controls": ["6.1"],
          "version": "2.0"
        }
      },
      "first_seen": "2026-03-15T10:00:00Z",
      "last_seen": "2026-04-18T12:00:00Z",
      "status": "recurring"
    }
  ],
  "total": 47,
  "offset": 0,
  "limit": 500
}
```

---

### GET /api/trends

Aggregate finding counts over time.

**Parameters:**

| Name | Type | Description |
|------|------|-------------|
| `days` | query | Lookback window in days (default: 30, max: 365) |
| `group_by` | query | `severity` (default), `cwe`, or `resource` |

**Response:**

```json
{
  "period": "30d",
  "data_points": [
    {
      "date": "2026-03-19",
      "critical": 5,
      "high": 15,
      "medium": 28,
      "low": 12
    },
    {
      "date": "2026-04-18",
      "critical": 3,
      "high": 12,
      "medium": 22,
      "low": 10
    }
  ]
}
```

---

### GET /api/compare

Compare two scans.

**Parameters:**

| Name | Type | Description |
|------|------|-------------|
| `baseline` | query | Baseline scan ID (required) |
| `current` | query | Current scan ID (required) |

**Response:**

```json
{
  "baseline_id": 1,
  "current_id": 2,
  "new_findings": 7,
  "resolved_findings": 12,
  "unchanged_findings": 128,
  "net_change": -5,
  "new": [
    {
      "id": "f-cred-08",
      "cwe_id": "CWE-798",
      "severity": "high",
      "resource": "rg-prod/kv-secrets-01"
    }
  ],
  "resolved": [
    {
      "id": "f-log-01",
      "cwe_id": "CWE-532",
      "severity": "high",
      "resource": "rg-prod/app-logging-01"
    }
  ]
}
```

**Errors:** `404` if either scan ID not found.

---

### GET /api/export/:format

Export a scan as a rendered report.

**Parameters:**

| Name | Type | Description |
|------|------|-------------|
| `format` | path | `html` or `pdf` |
| `scan_id` | query | Scan to export (default: latest) |

**Response:**

- `html` → `Content-Type: text/html` — self-contained HTML report
- `pdf` → `Content-Type: application/pdf` — PDF report

!!! note "Non-JSON Exception"
    Export endpoints are the only `/api/*` routes that return non-JSON content.

---

### POST /api/import

Import a SARIF file via the API.

**Request:**

- `Content-Type: application/json`
- Body: raw SARIF JSON (≤50 MB)
- Optional header: `X-Label: scan-label`

**Response:**

```json
{
  "scan_id": 3,
  "finding_count": 42,
  "label": "scan-label"
}
```

**Errors:**

| Code | Reason |
|------|--------|
| `400` | Invalid JSON or SARIF schema violation |
| `413` | Body exceeds 50 MB |
| `415` | Content-Type is not `application/json` |

---

### DELETE /api/scans/:id

Delete a scan and its findings.

**Parameters:**

| Name | Type | Description |
|------|------|-------------|
| `id` | path | Scan ID |

**Response:** `204 No Content`

**Errors:** `404` if scan ID not found.

## Security Headers

All responses include:

```
Content-Security-Policy: default-src 'self'
X-Content-Type-Options: nosniff
X-Frame-Options: DENY
X-XSS-Protection: 0
Referrer-Policy: no-referrer
```

## Request Limits

| Limit | Value |
|-------|-------|
| Max request body | 50 MB (import only) |
| Max query results | 5,000 findings per request |
| Rate limiting | None (localhost only) |

## SQLite Schema

The findings database (`~/.powderfinger/findings.db`) uses the following
schema:

```sql
CREATE TABLE scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    label TEXT,
    imported_at TEXT NOT NULL,
    source_file TEXT,
    finding_count INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE findings (
    id TEXT NOT NULL,
    scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    cwe_id TEXT NOT NULL,
    severity TEXT NOT NULL,
    resource TEXT,
    message TEXT,
    attack_json TEXT,        -- JSON: attack techniques array
    compliance_json TEXT,    -- JSON: compliance mappings
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'new',
    PRIMARY KEY (id, scan_id)
);

CREATE INDEX idx_findings_cwe ON findings(cwe_id);
CREATE INDEX idx_findings_severity ON findings(severity);
CREATE INDEX idx_findings_scan ON findings(scan_id);
```

All SQL queries are parameterized — no string concatenation is used for
query construction.

## See Also

- [How to Use the Findings Dashboard](../howto/sarif-dashboard.md) — Usage guide
- [Investigate a Tenant](../howto/investigate-tenant.md) — Producing SARIF for import
