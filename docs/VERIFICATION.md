# Verification and operating limits

Use Python 3.12 and Node 22.12+ or 24. Use separate databases, secrets and Compose projects for demo and live. Never point the smoke tests at production. Demo fixtures ship in /sample_data in the API image. The repository root is the backend build context.

## Local verification

From the backend directory in a clean environment with the development requirements installed, run `ruff check app tests migrations verify_postgres.py` and `python -m pytest -v`. The ordinary test fixtures use SQLite. For a separate PostgreSQL run, set CLOUDSENTINEL_DATABASE_URL to an empty disposable PostgreSQL database using postgresql+psycopg2, set CLOUDSENTINEL_AUTO_CREATE_TABLES=false, set a random CLOUDSENTINEL_JWT_SECRET and use demo mode. Run the following once per disposable database.

```bash
alembic upgrade head
alembic upgrade head
alembic check
python verify_postgres.py
```

The script creates accounts, changes security records and exhausts a test login budget. For the UI run `npm ci`, `npm test`, `npx tsc -b`, `npm run build` and `npm audit` in frontend. Run `pip-audit -r requirements-dev.txt` in backend. The deployment job in .github/workflows/ci.yml contains the reproducible Chrome and Docker sequence. It uses a fresh database and a temporary administrator. Use `docker compose config --quiet` to avoid printing interpolated secrets. Run `docker compose up --build --wait` and check both /api/health and a refreshed /overview at http://127.0.0.1:8080. The interface uses in-memory page selection and opens Overview after reload.

## Access and deployment

Bootstrap with the interactive CLI in README. In Administration, create accounts with unique credentials. Verify identity before resetting a password, deliver the replacement securely, and sign in again after changing your own account. Password changes invalidate prior sessions. There is no public sign-up, self-service recovery or forced password change. Only administrators manage users, inspect the latest 500 audit records or ingest telemetry. Analysts can also run detections, triage, manage incidents and assess compliance. Viewers have read access including posture queries and report downloads. A role change invalidates the previous token.

### Database and network

Keep both published ports on loopback. Choose an unused private /24 by setting SENTINEL_NETWORK_PREFIX to three octets, for example 10.77.22. Compose assigns .2 to PostgreSQL, .3 to Nginx, .4 to the API and .5 to the migration job. Recreate the project network when changing prefixes. Preserve the named volume. Uvicorn trusts exactly the configured .3 address. Standalone app.serve disables forwarded headers by default. Nginx overwrites incoming X-Forwarded-For with the direct peer. A shared gateway or additional proxy can merge clients into a single throttle bucket. Verify address attribution in the deployed network before remote access.

Use separate high-entropy owner, runtime and JWT secrets. Set POSTGRES_PASSWORD to the existing owner password when reusing a volume. Set CLOUDSENTINEL_RUNTIME_PASSWORD to a different generated value. The API and migration URLs contain no passwords. PGPASSWORD is supplied to libpq separately. Single-quote literal secrets in .env or export them securely. For a standalone SQLAlchemy URL containing a password, use a URL builder or percent-encode the password exactly once. Prefer a password-free URL with PGPASSWORD. Never print expanded Compose configuration.

The one-shot migrate service needs the existing database owner's privileges, including permission to manage a login. It applies Alembic and provisions sentinel_runtime with a SCRAM verifier. Use a dedicated PostgreSQL 16 database and cluster. Reserve this role name exclusively for CloudSentinel. Review existing grants, ownership and PUBLIC privileges before upgrading a customized cluster. The provisioning script grants required access and does not remove unrelated grants. Only the API login runs the web workload. It cannot administer the database or update or delete audit rows on a fresh installation. It can still insert audit entries. Administrators can modify stored history. Protect logs, backups and access to Docker environment metadata. To rotate credentials, coordinate a maintenance restart and rerun provisioning. Changing POSTGRES_PASSWORD in .env alone does not rotate an initialized cluster.

### Sessions and HTTPS

Require HTTPS at the public edge with a trusted certificate, HTTP redirection, HSTS after validation, and no public bypass to port 8000. Restrict CORS to the deployed origin and protect traffic to remote databases with verified TLS. The supplied loopback HTTP stack does not provide public TLS. Preserve sessionStorage for the current tab and page reloads. Same-origin scripts can read bearer tokens, so restrict scripts, retain the Nginx CSP and avoid third-party content. An HttpOnly cookie design would need CSRF protections and a coordinated authentication change.

Logout requests have an eight-second timeout. A confirmed logout invalidates outstanding tokens for the account. A rejected or unreachable request clears local credentials and warns if revocation could not be confirmed. A 401 means the presented credential is already unusable. If uncertain, sign in and sign out again when connected, or ask an administrator to reset the account password. Otherwise a copied token may remain usable until expiry.

CloudTrail and GuardDuty syncs and detection runs commit their database changes with the authenticated success audit entry. Rollback cannot undo read-only AWS calls. Compliance provides selected control mappings only.

### Browser verification

Run the deployment job on an isolated runner with Docker, Chrome and Node. Set CAPTURE_DEMO=1 for the browser step to refresh the seven portfolio screenshots from the demo UI. The test refuses live mode. For local verification, the production build was served by Windows Nginx using the repository server block with local paths, loopback ports and upstream address substituted. This validates the browser and proxy behavior independently of container startup.

## Live verification with an authorized read-only identity

Use a fresh local backend environment outside the demo stack. Supply an approved boto3 profile, attached workload role or complete temporary credential set through the process environment. Include AWS_SESSION_TOKEN with temporary keys. The optional AWS_ROLE_ARN requires sts:AssumeRole scoped to that read-only role and a matching trust policy. Compose forwards environment credentials and region. A host profile is not automatically mounted. Never print tokens or commit environment files.

Limit access to the target account, regions and monitored resources where AWS supports resource scoping. Use only actions required for the selected collectors. The application calls STS GetCallerIdentity for verification.

- CloudTrail — cloudtrail:LookupEvents, cloudtrail:DescribeTrails, cloudtrail:GetTrailStatus.
- GuardDuty — guardduty:ListDetectors, guardduty:ListFindings, guardduty:GetFindings.
- IAM — iam:GetAccountSummary, iam:GetAccountPasswordPolicy, iam:ListUsers, iam:ListRoles, iam:ListPolicies, iam:GetPolicyVersion, iam:GetRole, iam:GetLoginProfile, iam:ListAccessKeys, iam:GetAccessKeyLastUsed, iam:ListMFADevices, iam:ListAttachedUserPolicies, iam:ListAttachedRolePolicies, iam:ListUserPolicies, iam:ListRolePolicies, iam:GetUserPolicy, iam:GetRolePolicy.
- S3 — s3:ListAllMyBuckets, s3:GetBucketLocation, s3:GetBucketPublicAccessBlock, s3:GetBucketPolicy, s3:GetBucketAcl, s3:GetEncryptionConfiguration, s3:GetBucketVersioning, s3:GetBucketLogging. Trail bucket checks also need s3:GetBucketLogging.

From backend, after setting the region, credentials, dedicated database URL and JWT secret, use Bash and the installed project environment. Confirm the returned account before collecting any telemetry.

```bash
export CLOUDSENTINEL_MODE=live CLOUDSENTINEL_AUTO_CREATE_TABLES=false
python -c 'from app.aws.identity import get_caller_identity; print(get_caller_identity()["Account"])'
alembic upgrade head
python -m app.cli create-admin liveadmin admin@example.com
uvicorn app.main:app --host 127.0.0.1 --port 8000
```

In a second terminal, use the following Python command. This writes only to the local application database. Check the AWS console for matching region, event and finding counts within the configured lookback and limits. Zero results alone do not demonstrate successful ingestion.

```bash
python - <<'PY'
import getpass, httpx
with httpx.Client(base_url="http://127.0.0.1:8000/api/",timeout=120) as c:
    assert c.get("health").raise_for_status().json()["mode"] == "live"
    response = c.post("auth/login",json={"username":"liveadmin","password":getpass.getpass()})
    c.headers["Authorization"] = "Bearer " + response.raise_for_status().json()["access_token"]
    try:
        for service in ["iam","s3","cloudtrail/configuration"]:
            report = c.get("aws/"+service).raise_for_status().json()
            assert report["mode"] == "live"
            print(service,report["summary"])
        for source in ["cloudtrail","guardduty"]:
            result = c.post("aws/"+source+"/ingest").raise_for_status().json()
            assert result["data_source"] == "live"
            print(source,result["ingested"],result["duplicates"],len(result["errors"]))
        print(c.get("aws/status").raise_for_status().json()["counts"])
    finally:
        c.post("auth/logout").raise_for_status()
PY
```

