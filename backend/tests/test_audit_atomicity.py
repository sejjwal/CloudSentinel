import pytest
from sqlalchemy import event
from sqlalchemy.orm import Session

from app.models import Alert, AuditLog, AwsAccount, CloudEvent, GuardDutyFinding


@pytest.mark.parametrize("path, model", [
    ("aws/cloudtrail/ingest", CloudEvent),
    ("aws/guardduty/ingest", GuardDutyFinding),
    ("detections/run", Alert),
])
def test_failed_audit_rolls_back_operation(client, db_engine, path, model):
    # Reuse an existing account to exercise SQLite's SAVEPOINT behavior.
    source = "guardduty" if model is CloudEvent else "cloudtrail"
    assert client.post(f"/api/aws/{source}/ingest").is_success
    with Session(db_engine) as db:
        account = db.query(AwsAccount).first()
        before = (account.last_cloudtrail_sync_at, account.last_guardduty_sync_at)
        count = db.query(AuditLog).count()

    def reject(*_):
        raise RuntimeError("audit unavailable")

    event.listen(AuditLog, "before_insert", reject)
    try:
        with pytest.raises(RuntimeError, match="audit unavailable"):
            client.post("/api/" + path)
    finally:
        event.remove(AuditLog, "before_insert", reject)
    with Session(db_engine) as db:
        assert db.query(model).count() == 0
        assert db.query(AuditLog).count() == count
        account = db.query(AwsAccount).first()
        assert (account.last_cloudtrail_sync_at, account.last_guardduty_sync_at) == before
    assert client.post("/api/" + path).is_success
    with Session(db_engine) as db:
        assert db.query(model).count() > 0
        assert db.query(AuditLog).count() == count + 1
