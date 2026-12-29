"""Provision a restricted application login after migrations on the dedicated Compose DB."""
import os
from secrets import compare_digest

from psycopg2.extensions import encrypt_password
from psycopg2 import sql

from app.core.database import engine


def provision() -> None:
    password = os.environ["RUNTIME_PASSWORD"]
    if not password or compare_digest(password.encode(), os.environ["PGPASSWORD"].encode()):
        raise ValueError("Choose distinct, nonempty runtime and migration passwords")
    with engine.begin() as connection:
        raw = connection.connection.driver_connection
        verifier = encrypt_password(password, "sentinel_runtime", raw, algorithm="scram-sha-256")
        with raw.cursor() as cur:
            cur.execute("SELECT rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls "
                        "OR EXISTS (SELECT 1 FROM pg_auth_members WHERE member = r.oid) "
                        "FROM pg_roles r WHERE rolname = 'sentinel_runtime'")
            role = cur.fetchone()
            if role and role[0]:
                raise RuntimeError("Refusing to reuse an elevated database role")
            if not role:
                cur.execute("CREATE ROLE sentinel_runtime LOGIN")
            cur.execute(sql.SQL("ALTER ROLE sentinel_runtime PASSWORD {}").format(sql.Literal(verifier)))
            cur.execute("GRANT USAGE ON SCHEMA public TO sentinel_runtime")
            cur.execute("GRANT SELECT, INSERT ON audit_logs, alert_status_history, incident_timeline, "
                        "investigation_notes, incident_alerts, cloud_events TO sentinel_runtime")
            cur.execute("GRANT SELECT, INSERT, UPDATE ON users, security_assessments, compliance_checks, "
                        "detection_rules, alerts, incidents, aws_accounts, guardduty_findings, "
                        "login_throttles TO sentinel_runtime")
            cur.execute("GRANT DELETE ON login_throttles TO sentinel_runtime")
            cur.execute("GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO sentinel_runtime")


if __name__ == "__main__":
    provision()
