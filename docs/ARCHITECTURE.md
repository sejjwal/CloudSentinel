# CloudSentinel — Architecture

## 1. Goal

CloudSentinel is a read-only AWS security monitoring platform. It collects telemetry,
normalises it, runs detection rules, produces alerts, and supports analyst investigation and
incident response. It never changes AWS resources.

## 2. High-level components

```
AWS (CloudTrail, GuardDuty, IAM, S3, Security Hub, read-only IAM identity)
        |
        v
AWS Integration Layer (boto3, read-only clients; demo fixtures when mode=demo)
        |
        v
Ingestion -> Normalisation -> Persistence (deduplicated by event identifier)
        |
        v
Detection Engine (10 rules) -> Risk Scoring -> Alerts
        |
        v
Incident Management + Compliance Assessment + Reporting
        |
        v
FastAPI REST API (auth, RBAC, validation, pagination) -> React Dashboard
```

## 3. Module layout

Backend (`backend/app/`):

- `api/` — FastAPI routers. Only request validation and response shaping.
- `core/` — settings, database engine/session, security helpers.
- `models/` — SQLAlchemy ORM tables.
- `schemas/` — Pydantic request/response models.
- `services/` — business logic (ingestion, alerts, incidents, compliance, reports).
- `detections/` — detection rules and risk scoring. Pure functions over normalised events.
- `aws/` — boto3 clients and collectors. All calls are read-only.
- `migrations/` — Alembic schema history and database upgrades.

Frontend (`frontend/src/`):

- `components/` — layout and reusable UI.
- `pages/` — Overview, Threat Monitoring, Alerts, Incidents, Posture, Reports.
- `hooks/` — data fetching hooks.
- `services/` — typed API client with error normalisation.
- `types/` — shared TypeScript types.

## 4. Key decisions

| Decision | Reason |
| --- | --- |
| FastAPI + SQLAlchemy | Typed API with automatic OpenAPI docs; ORM keeps SQL portable between SQLite and PostgreSQL. |
| Normalised event model | Detections run on one internal format, so CloudTrail and demo data behave the same. |
| Demo vs live mode | `CLOUDSENTINEL_MODE` is explicit. Demo data is never mixed with live telemetry. |
| Read-only AWS layer | No write/delete boto3 calls exist. Response recommendations need human action. |
| Deterministic detection rules | Transparent heuristics that an analyst or interviewer can explain and test. |
| SQLite locally, PostgreSQL in Docker | Zero-setup development; production-like database in compose. |\n| Alembic migrations | Versioned schema upgrades are applied before the Docker API process starts. |
| Token auth with RBAC | Admin, Analyst, Viewer roles; passwords hashed with Argon2id. |

## 5. Data flow for a detection

1. Collector fetches raw CloudTrail records or GuardDuty findings (or loads demo fixtures).
2. Parser maps each record to the normalised `CloudEvent` / `GuardDutyFinding` schema.
3. Records are inserted with an event identifier + unique constraint; duplicates are skipped.
4. Detection engine loads persisted events and evaluates each rule.
5. Each match creates a detection result with rule ID, severity, reason and investigation steps.
6. Risk scoring adjusts severity based on resource sensitivity, exposure, confidence and frequency.
7. An alert is stored once per (rule, event); status changes go to the audit log.
8. Analysts triage alerts, open incidents, add notes and close with a resolution.

## 6. Security boundaries

- No AWS credentials in code, logs, API responses or reports.
- Live mode requires an IAM user or role with read-only policies only.
- Application auth protects all non-health endpoints; roles restrict write actions.
- CORS is restricted to configured origins.
