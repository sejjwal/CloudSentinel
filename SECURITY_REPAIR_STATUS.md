# CloudSentinel security repair status

See [verification results](COMPLETION_STATUS.md) and [deployment instructions](docs/VERIFICATION.md). Results apply to the local finalization run. No external production assessment was performed.

| Control | Status | Evidence and limits |
| --- | --- | --- |
| Database credential handling | PASS | Compose and the PostgreSQL CI job pass passwords separately through libpq. Real PostgreSQL accepted distinct owner and runtime passwords containing reserved characters. Alembic and application URLs contain no Compose password. |
| Database privileges | PASS | A dedicated migration job provisions the API login. A fresh PostgreSQL cluster denied schema creation and audit updates and deletes to sentinel_runtime. Existing installations require a review of inherited permissions. |
| Telemetry and detection audit consistency | PASS | CloudTrail, GuardDuty and detection routes commit data and authenticated audit entries together. Injected audit failures rolled back rows and sync timestamps on SQLite. The API account can insert audit rows. Database administrators retain control over history. |
| Proxy attribution and throttling | PASS | A shared private /24 prefix determines bridge addresses. Only the single Nginx peer is trusted. Middleware tests reject broad trust and ignore forwarded addresses from other clients. Actual Docker peer addresses remain unverified. |
| User administration and authorization | PASS | Administrator UI supports accounts, roles, password resets, activation and audit inspection. Browser checks confirmed Analyst ingestion and Viewer detection requests returned 403. No public registration. |
| Session handling | PASS | Successful logout invalidates tokens. Offline and non-success logout tests verified local clearing and the revocation warning. An invalid presented token needs no further local use. An unreachable server cannot guarantee remote revocation. |
| HTTP transport | NOT RUN | Nginx and the API ran on loopback HTTP. Require HTTPS and trusted proxy verification before exposing the UI. Session storage is accessible to same-origin JavaScript. |
| Docker runtime | BLOCKED | Compose CLI validation passed. No Docker Engine endpoint was available to build or run containers. |
| GitHub Actions | BLOCKED | No remote or accessible repository was available. Local checks do not establish a hosted workflow result. |
| Live AWS | BLOCKED | No authorized read-only identity was available. The browser workflow used demo fixtures only. |

## Deployment decisions

Use distinct secrets for the database owner, runtime role and JWT signing. Restrict access to the host and container environment. On a new cluster the API has no migration privileges. It retains write access to application data and can insert audit records. Use independent protected audit storage where tamper resistance is required. Verify that a new login and successful logout revoke outstanding tokens after a network outage. Review forwarded client addresses behind any additional reverse proxy before relying on per-IP limits. Selected compliance mappings provide evidence for review and do not constitute certification.
