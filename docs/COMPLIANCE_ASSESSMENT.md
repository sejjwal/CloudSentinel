# CloudSentinel — Compliance Assessment Mapping (Phase 7)

Phase 7 maps existing automated evidence to selected compliance controls and
stores an assessment snapshot.

- **Evidence sources:** Phase 4 posture checks (IAM, S3, CloudTrail) and alert or
  incident records (triage, resolutions, investigation notes, closures).
- **Read-only:** an assessment never changes AWS resources, alerts or incidents.
- **Indicative mapping:** the mapping is a starting point for review. It is not a
  certification and not an audit opinion. Confirm the mapping with a compliance team.
- **Mode isolation:** an assessment reads only the current operating mode (`demo`
  or `live`). Stored assessments are filtered by mode too.
- **No secrets:** evidence holds check IDs, resource names, titles, severities,
  alert/incident references and counts. It never holds credentials or raw policy
  documents.

## Endpoints

| Endpoint | Description |
| --- | --- |
| `GET /api/compliance/frameworks` | Catalog of frameworks and control mappings |
| `POST /api/compliance/assessments` | Run and store an assessment (`201`) |
| `GET /api/compliance/assessments` | List stored assessments for the mode (newest first, paginated) |
| `GET /api/compliance/assessments/{id}` | One assessment with all control results |

Request body for `POST /api/compliance/assessments` (the body is optional):

```json
{
  "scope": "full",
  "frameworks": ["CIS", "NIST", "SOC2"]
}
```

- `scope`: `full` (default), `posture` (checks only) or `operations` (alerts and
  incidents only).
- `frameworks`: optional non-empty subset of `CIS`, `NIST`, `SOC2`. Defaults to all.

Error mapping:

| Status | Cause |
| --- | --- |
| `404` | Assessment ID does not exist in the current mode |
| `422` | Invalid scope or framework, empty framework list, or no control matches the selection |
| `502` | AWS posture request failed in live mode |
| `503` | Live mode has no usable AWS credentials |

## Frameworks and control mappings

`GET /api/compliance/frameworks` returns the framework list, control descriptions,
mapped check keys, risk level, remediation and a disclaimer. There are 30 control
mappings in the catalog: 26 posture controls and 4 operational evidence controls.

### CIS AWS Foundations Benchmark v2.0

| Control | Description | Check keys | Risk |
| --- | --- | --- | --- |
| 1.05 | MFA enabled for the root user account | IAM-001 | Critical |
| 1.08 | IAM password policy requires at least 14 characters | IAM-002 | High |
| 1.10 | MFA enabled for IAM users with a console password | IAM-003 | High |
| 1.12 | Credentials unused for 45 days or more are disabled | IAM-006 | Medium |
| 1.13 | One active access key per IAM user | IAM-005 | Medium |
| 1.14 | Access keys rotated every 90 days or less | IAM-004 | Medium |
| 1.16 | No attached IAM policies with full `*:*` administrative privileges | IAM-007 | High |
| 2.01.04 | S3 bucket Block Public Access settings enabled | S3-001 | High |
| 3.01 | CloudTrail enabled in all regions (multi-region trail) | CT-001, CT-002 | High |
| 3.02 | CloudTrail log file validation enabled | CT-003 | Medium |
| 3.06 | S3 bucket access logging enabled on the CloudTrail bucket | CT-004 | Medium |

Note: IAM-006 flags credentials unused for 45 days or more, matching CIS AWS
Foundations Benchmark v2.0 control 1.12. The control fails on the CloudSentinel threshold. The
remediation text states this difference.

### NIST SP 800-53 Rev. 5

| Control | Description | Check keys | Risk |
| --- | --- | --- | --- |
| IA-2(1) | Multi-factor authentication to privileged accounts | IAM-001, IAM-003 | Critical |
| IA-5 | Authenticator management | IAM-002, IAM-004, IAM-005 | High |
| AC-2(3) | Disable accounts after inactivity | IAM-006 | Medium |
| AC-6 | Least privilege | IAM-007, IAM-008 | High |
| AC-3 | Access enforcement | S3-001, S3-002, S3-003 | Critical |
| SC-28 | Protection of information at rest | S3-004 | Medium |
| CP-9 | System backup | S3-005 | Low |
| AU-12 | Audit record generation | S3-006, CT-001, CT-002 | High |
| AU-9 | Protection of audit information | CT-003, CT-004 | Medium |
| AU-6 | Audit record review, analysis, and reporting | ALERT-001, ALERT-002 | High |
| IR-4 | Incident handling | INCIDENT-001, INCIDENT-002 | High |

### SOC 2 Trust Services Criteria (2017)

| Control | Description | Check keys | Risk |
| --- | --- | --- | --- |
| CC6.1 | Logical and physical access controls | IAM-001, IAM-002, IAM-003, IAM-004, IAM-005 | Critical |
| CC6.3 | Authorizes, modifies, or removes access | IAM-006, IAM-007, IAM-008 | High |
| CC6.6 | System boundaries and protection from external threats | S3-001, S3-002, S3-003 | Critical |
| C1.1 | Confidentiality commitments | S3-004 | Medium |
| A1.2 | Backup, recovery, and contingency plans | S3-005 | Low |
| CC7.2 | Monitors system components for security events | S3-006, CT-001, CT-002, CT-003, CT-004 | High |
| CC7.3 | Evaluates security events | ALERT-001, ALERT-002 | High |
| CC7.4 | Responds to identified security incidents | INCIDENT-001, INCIDENT-002 | High |

## Result logic

Posture controls:

- `Fail` when at least one mapped check ID has a finding in the posture report
  for the current mode.
- `Pass` when no mapped check ID has a finding. Checks skipped by an analyzer
  produce no finding, so they do not fail a control.
- Evidence includes each mapped check result, the count of failed findings, up to
  five sample findings (resource, severity, title), and the posture report
  summary per category (mode, generated time, evaluated/failed counts).

Operational controls come from alerts and incidents in the current mode:

| Check | Pass condition | Evidence |
| --- | --- | --- |
| ALERT-001 | No alert with severity `Critical` or `High` has status `New` | Count of Critical/High alerts and sample untriaged alerts |
| ALERT-002 | Every alert with status `Resolved` or `False Positive` has a non-empty resolution note | Count of resolved/dismissed alerts and sample alerts without a note |
| INCIDENT-001 | Every open incident (status not `Closure`) has at least one investigation note | Count of open incidents and sample incidents without notes |
| INCIDENT-002 | Every closed incident (status `Closure`) has resolution details and a `closed_at` time | Count of closed incidents and sample incomplete incidents |

An operational control fails when any mapped operational check fails. Evidence
includes each mapped check title, result, checked count, failed count and up to
five sample failures. A check with zero records is a `Pass` and shows
`checked: 0`.

Each stored control row holds: `framework`, `control_id`, `control_description`,
`check_key` (comma-joined mapped check IDs), `automated`, `result` (`Pass`, `Fail`
or `Manual`), `risk_level`, `evidence`, `remediation` and `evaluated_at`. The
catalog supports `automated: false` (result `Manual`, counted in `checks_manual`),
but no manual-only controls are included in this phase.

## Summary and audit

`summary` in the response and stored row:

```json
{
  "frameworks": ["CIS", "NIST", "SOC2"],
  "total": 30,
  "passed": 2,
  "failed": 28,
  "manual": 0,
  "pass_rate": 6.7,
  "by_framework": [
    {"key": "CIS", "name": "CIS AWS Foundations Benchmark v2.0", "total": 11, "passed": 0, "failed": 11, "manual": 0, "pass_rate": 0.0}
  ],
  "failed_by_risk_level": {"Critical": 5, "High": 12, "Medium": 9, "Low": 2, "Informational": 0}
}
```

`pass_rate` is the percentage of automated checks that passed, rounded to one
decimal. It is `0.0` when there are no automated checks.

Creating an assessment writes one audit row with action
`compliance.assessment_created`, entity type `compliance_assessment`, the
assessment ID, scope, mode, frameworks and counts. Authenticated actor ID,
username and request source IP are recorded.

## Demo result

With the demo fixtures ingested and detections run, before any alert or incident
work, a full assessment has 30 checks: 2 passed and 28 failed (6.7% pass rate).
All 26 posture controls fail because every demo posture check has at least one
failing resource. The operational controls pass for `IR-4` and `CC7.4` because
there are no open incidents without notes and no closed incidents. `ALERT-001`
fails because demo alerts are new, so `AU-6` and `CC7.3` fail.

Alert triage, alert resolution notes, incident notes and incident closure change
the operational results on later assessments. Old assessments keep their
original evidence.

## Limitations and next phases

- Mappings cover a selected subset of each framework. They do not cover every
  control in CIS v2.0, NIST SP 800-53 Rev. 5 or SOC 2.
- Posture checks cover a limited set of IAM, S3 and CloudTrail settings. There
  are no checks for networking, compute, databases, logging pipelines or
  organization-level controls yet.
- Alert and incident checks use simple rules (no age threshold, no sampling).
- Manual-only controls and custom frameworks are not supported.

## Dashboard page

The frontend Compliance page (sidebar item **Compliance**) has these parts:

- **Run a new assessment:** choose the scope (`full`, `posture` or `operations`)
  and one or more frameworks, then select **Run assessment**. The page sends
  `POST /api/compliance/assessments`.
- **Past assessments:** newest first, in the current mode. Select an item to load
  its detail with `GET /api/compliance/assessments/{id}`.
- **Summary cards:** pass rate, passed controls, failed controls, and total.
- **Framework scores:** pass rate bar and passed/failed counts for each framework.
- **Failed controls:** control ID, framework, risk level, mapped check keys,
  description, remediation, and evidence. Evidence shows each mapped check result
  with up to five sample findings or failures.
- **Demo banner:** shown when the assessment mode is `demo`.
- **Disclaimer:** shown from `GET /api/compliance/frameworks`.

The page is read-only apart from creating new assessments. Old assessments keep
their stored evidence.

## Tests

- `backend/tests/test_compliance_engine.py`: catalog coverage and filtering,
  pass/fail aggregation, manual result handling, operational evidence, demo
  posture mapping and summary math.
- `backend/tests/test_compliance_api.py`: full assessment persistence, audit
  row, listing and detail, catalog endpoint, subset and scope validation,
  alert/incident evidence changes, mode isolation and live AWS error mapping.
- `frontend/src/pages/Compliance.test.tsx`: past assessment list, demo label,
  framework scores, failed controls with evidence, running a new assessment, and
  the error state.
