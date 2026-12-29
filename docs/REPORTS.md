# CloudSentinel — Security and Compliance Reports (Phase 8)

Phase 8 adds read-only report exports for alerts, incidents, posture findings
and stored compliance assessment results. Each report downloads as a file.

- **Read-only:** an export never changes AWS resources, alerts, incidents or
  assessments. It writes one audit log row.
- **Mode isolation:** an export reads only the current operating mode (`demo` or
  `live`). Demo exports contain synthetic records only.
- **No secrets:** exports contain the same fields as the API responses. They never
  include credentials, access key secrets or passwords.
- **Demo label:** demo JSON reports set `demo_data: true` and a `notice` that
  starts with `DEMO DATA`. The CSV files include the `is_demo` column and have
  `demo` in the file name.

## Endpoints

| Endpoint | Description |
| --- | --- |
| `GET /api/reports` | Report catalog: types, formats and export notice |
| `GET /api/reports/alerts` | All alerts in the current mode |
| `GET /api/reports/incidents` | All incidents with linked alerts, timeline and notes |
| `GET /api/reports/posture` | IAM, S3 and CloudTrail posture findings |
| `GET /api/reports/assessments` | Latest stored compliance assessment, or one selected assessment |

Query parameters for `GET /api/reports/{report_type}`:

- `format`: `json` (default) or `csv`.
- `assessment_id`: optional positive integer. Used by the `assessments` report
  to select one stored assessment. Without it, the newest assessment in the
  current mode is exported.

Each download response has:

- `Content-Disposition: attachment; filename="cloudsentinel-<type>-<mode>-<UTC timestamp>.<json|csv>"`
- `Content-Type: application/json` or `text/csv; charset=utf-8`

Error mapping:

| Status | Cause |
| --- | --- |
| `404` | Unknown report type, assessment not found in the current mode, or no assessment exists yet |
| `422` | Unknown format or invalid `assessment_id` |
| `502` / `503` | Posture report failed in live mode or live AWS credentials are missing |

## JSON report shape

Every JSON report holds:

```json
{
  "report_type": "alerts",
  "mode": "demo",
  "demo_data": true,
  "notice": "DEMO DATA — synthetic sample records for demonstration only. Not from a real AWS account.",
  "total": 26,
  "alerts": []
}
```

The record key depends on the type:

| Report | Keys |
| --- | --- |
| `alerts` | `total`, `alerts[]` |
| `incidents` | `total`, `incidents[]` with nested `alerts[]`, `timeline[]`, `notes[]` |
| `posture` | `summary` (totals and per-category summary) and `reports` (`iam`, `s3`, `cloudtrail` posture reports) |
| `assessments` | `disclaimer` and `assessment` with `summary` and `checks[]` |

## CSV columns

| Report | Columns |
| --- | --- |
| `alerts` | `id`, `rule_id`, `title`, `severity`, `risk_score`, `confidence`, `status`, `affected_resource`, `detection_reason`, `resolution`, `is_demo`, `created_at`, `updated_at`, `acknowledged_at`, `resolved_at` |
| `incidents` | `id`, `reference`, `title`, `severity`, `status`, `alert_ids`, `owner_id`, `resolution_details`, `is_demo`, `timeline_events`, `notes_count`, `created_at`, `updated_at`, `closed_at` |
| `posture` | `category`, `check_id`, `title`, `resource`, `resource_type`, `severity`, `description`, `evidence`, `remediation` |
| `assessments` | `assessment_id`, `mode`, `scope`, `framework`, `control_id`, `control_description`, `check_key`, `automated`, `result`, `risk_level`, `evidence`, `remediation`, `evaluated_at` |

One CSV row is one record: one alert, one incident, one posture finding or one
assessment control check. List and object values are stored as JSON text. A
`null` value is an empty cell. Timestamps are UTC ISO 8601 text.

CSV cells that start with `=`, `+`, `-` or `@` get a leading apostrophe (`'`).
Spreadsheet programs then show the cell as text and do not run it as a formula.
JSON reports keep the original value.

## Audit

Each export writes one audit row with action `report.exported`, entity type
`report`, entity ID equal to the report type, and details: `report_type`,
`format`, `mode`, `record_count` and, for assessments, `assessment_id`. The
authenticated actor ID, username and request source IP are recorded.

## Dashboard page

The frontend Reports page (sidebar item **Reports**) has these parts:

- **Report type:** choose alerts, incidents, posture findings or compliance
  assessment. Each option shows a short description.
- **Format:** JSON or CSV.
- **Assessment (for assessment reports):** choose a stored assessment. The
  newest one is selected by default. If no assessment exists, the page asks you
  to run one on the Compliance page and disables the download button.
- **Download:** sends `GET /api/reports/{type}?format=...&assessment_id=...` and
  saves the returned file with the server file name.
- **Demo banner:** shown in demo mode.
- **Export notice and last download:** the notice comes from `GET /api/reports`.

## Limitations and next phases

- Reports are point-in-time exports. They are not scheduled and not stored on
  the server.
- Formats are JSON and CSV only. PDF is not supported.
- Live AWS posture reports make read-only AWS calls at export time when the
  posture report is selected.

## Tests

- `backend/tests/test_reports_api.py`: catalog, JSON and CSV alert export with
  mode isolation and audit rows, incident export with linked alerts, timeline
  and notes, posture export totals and rows, assessment export selection and
  missing assessment, validation errors.
- `frontend/src/pages/Reports.test.tsx`: report type and format selection,
  download request and saved file name, assessment selection, disabled state
  without assessments, and the error state.
