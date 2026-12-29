# CloudSentinel

## Security and deployment

**Implemented:** bearer JWT authentication (30-minute default), Argon2 password
hashing, logout revocation, Admin / Analyst / Viewer authorization, protected
API routes, authenticated audit actors for alert, incident, compliance and
report changes, and IAM-006 at the CIS AWS Foundations Benchmark v2.0 45-day
threshold. Public registration is removed. Bootstrap the initial administrator
after applying migrations with `docker compose exec backend python -m app.cli create-admin <username> <email>`;
the command prompts for the password inside the running backend container. Admins assign the Analyst and Viewer roles.

Set `CLOUDSENTINEL_JWT_SECRET` to a random value of at least 32 characters.
For deployments, set `CLOUDSENTINEL_MODE=live`, `CLOUDSENTINEL_DATABASE_URL`, a
restricted `CLOUDSENTINEL_CORS_ORIGINS`. Public registration is not available.
AWS access uses the boto3 credential chain or an attached IAM role; grant only
the read permissions documented under AWS integration. Do not put AWS keys in
the image or source.

Run Compose with separate `POSTGRES_PASSWORD`, `CLOUDSENTINEL_RUNTIME_PASSWORD` and `CLOUDSENTINEL_JWT_SECRET`
exported, then `docker compose up --build`. A one-shot migration service applies Alembic
migrations and provisions a restricted API login before serving; the database is persistent in the named volume.
Development can still use SQLite and auto-created tables in demo mode.

Run backend checks with `cd backend; pip install -r requirements-dev.txt; ruff check app tests migrations; pytest -q`.
Run frontend checks with `cd frontend; npm ci; npm test; npm run build`.
See [verification results](COMPLETION_STATUS.md) and the [operations guide](docs/VERIFICATION.md) for CI, browser checks, upgrade testing, AWS permissions and live commands.

Sign in and open Threat Monitoring to ingest both demo sources, run detections and review alerts. Use Cloud Posture to inspect IAM, S3 and CloudTrail evidence. Administration supports account creation, roles, activation, password reset and audit review.
Platform MFA is deferred. AWS IAM MFA posture checks remain. Login throttling counts
all login requests, successful and failed, in one persistent per-IP 15-minute window
(30 requests). This also limits username-rotation attempts; users behind a shared
address share the same budget.

Cloud security monitoring and threat detection platform for AWS. Read-only by design.

> See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [docs/DETECTION_RULES.md](docs/DETECTION_RULES.md), [docs/POSTURE_CHECKS.md](docs/POSTURE_CHECKS.md), [docs/ALERT_WORKFLOW.md](docs/ALERT_WORKFLOW.md), [docs/INCIDENT_WORKFLOW.md](docs/INCIDENT_WORKFLOW.md), [docs/COMPLIANCE_ASSESSMENT.md](docs/COMPLIANCE_ASSESSMENT.md) and [docs/REPORTS.md](docs/REPORTS.md).
>
> Demo ingestion (default `demo` mode): `POST /api/aws/cloudtrail/ingest` and
> `POST /api/aws/guardduty/ingest`. List data: `GET /api/aws/cloudtrail`,
> `GET /api/aws/guardduty`, `GET /api/aws/status`. Live mode requires read-only AWS
> credentials (`AWS_ACCESS_KEY_ID`/`AWS_SECRET_ACCESS_KEY` or `AWS_ROLE_ARN`).
>
> Detections: `POST /api/detections/run` (evaluate the 10 rules, create alerts),
> `GET /api/detections` (filterable alert list), `GET /api/detections/rules`.
>
> Posture (read-only configuration checks): `GET /api/aws/iam`, `GET /api/aws/s3`,
> `GET /api/aws/cloudtrail/configuration`. Findings include evidence and a recommended
> human remediation. Demo snapshots are labeled DEMO DATA in `sample_data/`.
>
> Alert workflow: `GET /api/alerts`, `GET /api/alerts/{id}`,
> `PATCH /api/alerts/{id}/status`. Every status change writes alert history and an audit
> log entry. The dashboard Alerts page supports filtering, pagination and triage.
>
> Incident workflow: `GET /api/incidents`, `POST /api/incidents` (from alerts),
> `GET /api/incidents/{id}`, `PATCH /api/incidents/{id}/status`
> (Detection -> Triage -> Investigation -> Containment Recommendation -> Resolution ->
> Closure), `POST /api/incidents/{id}/notes`, `POST /api/incidents/{id}/alerts`.
> Incidents record a timeline, investigation notes and audit entries. No AWS action or
> automatic containment is performed. The dashboard Incidents page supports listing,
> creating from an alert, stage changes, timeline and notes.
>
> Compliance assessment: `POST /api/compliance/assessments` (map posture checks and
> alert/incident evidence to CIS AWS Foundations v2.0, NIST SP 800-53 Rev. 5 and SOC 2
> controls), `GET /api/compliance/assessments`, `GET /api/compliance/assessments/{id}`,
> `GET /api/compliance/frameworks`. Assessments are stored with evidence and one audit
> row. The mapping is indicative and not a certification. The dashboard Compliance
> page runs assessments, lists past assessments, and shows framework scores and failed
> controls with their evidence.
>
> Reports: `GET /api/reports` (report catalog), `GET /api/reports/alerts`,
> `GET /api/reports/incidents`, `GET /api/reports/posture` and
> `GET /api/reports/assessments` (optional `assessment_id`). Use `?format=json` or
> `?format=csv` to download a file (`Content-Disposition: attachment`). Reports use the
> current mode only, never include secrets, and write one audit row per export. The
> dashboard Reports page chooses a report type, format and assessment, then downloads
> the file.

## Demo screenshots

![Overview after demo ingestion and assessment](docs/screenshots/phase1-overview.png)

[Threat monitoring](docs/screenshots/threat-monitoring.png) · [Alerts](docs/screenshots/phase5-alerts.png) · [Incidents](docs/screenshots/phase6-incidents.png) · [Cloud posture](docs/screenshots/cloud-posture.png) · [Compliance](docs/screenshots/phase7-compliance.png) · [Reports](docs/screenshots/phase8-reports.png)

## Stack

- Backend: Python 3.12, FastAPI, Pydantic, SQLAlchemy, Boto3, Uvicorn
- Frontend: React, TypeScript, Vite, Tailwind CSS, Recharts, Lucide
- Database: SQLite locally, PostgreSQL in production
- Tests: Pytest, HTTPX, Moto, Vitest, React Testing Library

## Local setup with Python 3.12 and Node 22.12+ or 24

Backend (terminal 1):

```bash
cd backend
python3 -m venv .venv
.venv/bin/pip install -r requirements-dev.txt
export CLOUDSENTINEL_JWT_SECRET="$(openssl rand -hex 32)"
.venv/bin/alembic upgrade head
.venv/bin/python -m app.cli create-admin admin admin@example.com
.venv/bin/uvicorn app.main:app --reload --port 8000
```

Frontend (terminal 2):

```bash
cd frontend
npm ci
npm run dev
```

Open http://localhost:5173. API docs: http://localhost:8000/docs. Health: http://localhost:8000/api/health.

## Tests

```bash
cd backend && .venv/bin/pytest
cd frontend && npm test
cd frontend && npm run build
```

See the `docs/` directory for architecture, detection, posture, alert, incident, compliance and reporting details.

## Docker Compose

Docker Compose starts PostgreSQL, the FastAPI backend and the React dashboard served by Nginx.
The default mode is `demo`; switch to `live` only after configuring a read-only AWS identity.

```bash
cp .env.example .env
# Set independent POSTGRES_PASSWORD and CLOUDSENTINEL_RUNTIME_PASSWORD values in .env and
# CLOUDSENTINEL_JWT_SECRET to a random secret of at least 32 characters.
docker compose config --quiet
docker compose up --build --wait
```

Generate each value separately. Compose passes database passwords to libpq outside the URL. Single-quote secrets containing literal dollar signs in .env.

```bash
openssl rand -hex 24   # POSTGRES_PASSWORD
openssl rand -hex 24   # CLOUDSENTINEL_RUNTIME_PASSWORD
openssl rand -hex 32   # CLOUDSENTINEL_JWT_SECRET
```

Open the dashboard at http://localhost:8080. The backend API is bound to localhost only:
http://localhost:8000/docs and http://localhost:8000/api/health. The frontend Nginx proxy
forwards `/api/` requests to the backend over the private Compose network.

The API and migration containers use the same backend Dockerfile. Only the migration job connects as the database owner. Uvicorn runs as an unprivileged OS user and connects as sentinel_runtime. Keep the existing database password when upgrading a volume. Set SENTINEL_NETWORK_PREFIX to three private IPv4 octets such as 10.77.22 if the default bridge overlaps another route. See [deployment limits](docs/VERIFICATION.md#access-and-deployment) before remote use. The PostgreSQL data is stored in a named volume.

Create the initial administrator after the stack is healthy:

```bash
docker compose exec backend python -m app.cli create-admin admin admin@example.com
```

For live AWS collection, set `CLOUDSENTINEL_MODE=live` and configure a read-only AWS
identity using the boto3 credential chain or an attached workload role. Do not place
credentials in the image or source. Stop the stack with `docker compose down`; add `-v`
only when you intentionally want to delete the PostgreSQL data volume.

