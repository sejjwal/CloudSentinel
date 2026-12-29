import copy

import pytest
from sqlalchemy.orm import Session

from app.models.telemetry import AwsAccount, CloudEvent, GuardDutyFinding
from app.services.accounts import DEMO_ACCOUNT_ALIAS, DEMO_ACCOUNT_ID, DEMO_REGION, ensure_account
from app.services.demo import load_demo_cloudtrail_records, load_demo_guardduty_findings
from app.services.errors import ModeIsolationError, ServiceError
from app.services.ingestion import (
    enforce_mode_isolation,
    ingest_cloudtrail_records,
    ingest_guardduty_records,
)


def make_demo_account(db: Session) -> AwsAccount:
    account = ensure_account(
        db,
        DEMO_ACCOUNT_ID,
        region=DEMO_REGION,
        mode="demo",
        alias=DEMO_ACCOUNT_ALIAS,
        is_demo=True,
    )
    db.commit()
    return account


def test_demo_cloudtrail_ingestion_and_dedup(db_session: Session) -> None:
    account = make_demo_account(db_session)
    records = load_demo_cloudtrail_records()
    assert len(records) == 23

    first = ingest_cloudtrail_records(db_session, records, account, is_demo=True, mode="demo")
    assert first.total == 23
    assert first.ingested == 23
    assert first.duplicates == 0
    assert first.skipped == 0
    assert first.data_source == "demo"

    second = ingest_cloudtrail_records(db_session, records, account, is_demo=True, mode="demo")
    assert second.ingested == 0
    assert second.duplicates == 23
    assert db_session.query(CloudEvent).count() == 23


def test_cloudtrail_ingestion_skips_malformed_and_reports_errors(db_session: Session) -> None:
    account = make_demo_account(db_session)
    valid = load_demo_cloudtrail_records()[0]
    records = [valid, {"eventName": "Broken"}, "{not-json"]

    outcome = ingest_cloudtrail_records(db_session, records, account, is_demo=True, mode="demo")
    assert outcome.total == 3
    assert outcome.ingested == 1
    assert outcome.skipped == 2
    assert len(outcome.errors) == 2
    assert "eventID" in outcome.errors[0]
    assert db_session.query(CloudEvent).count() == 1


def test_demo_secrets_are_redacted_before_storage(db_session: Session) -> None:
    account = make_demo_account(db_session)
    ingest_cloudtrail_records(
        db_session, load_demo_cloudtrail_records(), account, is_demo=True, mode="demo"
    )
    event = db_session.query(CloudEvent).filter_by(event_id="demo-ct-0012").one()
    access_key = event.response_elements["accessKey"]
    assert access_key["secretAccessKey"] == "[REDACTED]"
    assert access_key["sessionToken"] == "[REDACTED]"
    assert "DEMO-NOT-A-REAL-SECRET" not in str(event.raw_event)


def test_demo_guardduty_ingestion_update_and_dedup(db_session: Session) -> None:
    account = make_demo_account(db_session)
    findings = load_demo_guardduty_findings()
    assert len(findings) == 6

    first = ingest_guardduty_records(db_session, findings, account, is_demo=True, mode="demo")
    assert first.ingested == 6
    assert first.duplicates == 0
    assert db_session.query(GuardDutyFinding).count() == 6

    second = ingest_guardduty_records(db_session, findings, account, is_demo=True, mode="demo")
    assert second.ingested == 0
    assert second.duplicates == 6
    assert second.updated == 0

    changed = copy.deepcopy(findings)
    changed[0]["Status"] = "ARCHIVED"
    changed[0]["Severity"] = 9.5
    third = ingest_guardduty_records(db_session, changed, account, is_demo=True, mode="demo")
    assert third.updated == 1
    assert third.duplicates == 5
    assert third.ingested == 0

    updated = db_session.query(GuardDutyFinding).filter_by(finding_id="demo-gd-0001").one()
    assert updated.status == "ARCHIVED"
    assert updated.severity == 9.5
    assert updated.severity_label == "Critical"


def test_guardduty_ingestion_skips_malformed_findings(db_session: Session) -> None:
    account = make_demo_account(db_session)
    findings = [load_demo_guardduty_findings()[0], {"Type": "NoId"}, {"Id": "x", "Type": "T", "Severity": "bad"}]
    outcome = ingest_guardduty_records(db_session, findings, account, is_demo=True, mode="demo")
    assert outcome.ingested == 1
    assert outcome.skipped == 2
    assert len(outcome.errors) == 2


def test_mode_isolation_blocks_mixed_sources(db_session: Session) -> None:
    account = make_demo_account(db_session)
    records = load_demo_cloudtrail_records()
    findings = load_demo_guardduty_findings()

    with pytest.raises(ModeIsolationError):
        ingest_cloudtrail_records(db_session, records, account, is_demo=False, mode="demo")
    with pytest.raises(ModeIsolationError):
        ingest_cloudtrail_records(db_session, records, account, is_demo=True, mode="live")
    with pytest.raises(ModeIsolationError):
        ingest_guardduty_records(db_session, findings, account, is_demo=False, mode="demo")
    with pytest.raises(ModeIsolationError):
        ingest_guardduty_records(db_session, findings, account, is_demo=True, mode="live")

    assert db_session.query(CloudEvent).count() == 0
    assert db_session.query(GuardDutyFinding).count() == 0
    with pytest.raises(ModeIsolationError):
        enforce_mode_isolation(False, "demo")


def test_account_cannot_change_mode_and_rejects_bad_ids(db_session: Session) -> None:
    make_demo_account(db_session)
    with pytest.raises(ModeIsolationError):
        ensure_account(db_session, DEMO_ACCOUNT_ID, region=DEMO_REGION, mode="live", is_demo=False)
    with pytest.raises(ServiceError):
        ensure_account(db_session, "not-an-account", region=DEMO_REGION, mode="demo", is_demo=True)
    with pytest.raises(ServiceError):
        ensure_account(db_session, DEMO_ACCOUNT_ID, region=DEMO_REGION, mode="other", is_demo=True)


def test_finding_cannot_overwrite_another_mode(db_session):
    account = make_demo_account(db_session)
    findings = load_demo_guardduty_findings()
    ingest_guardduty_records(db_session, findings, account, is_demo=True, mode="demo")
    stored = db_session.query(GuardDutyFinding).first()
    stored.is_demo = False
    db_session.commit()
    with pytest.raises(ModeIsolationError):
        ingest_guardduty_records(db_session, findings, account, is_demo=True, mode="demo")
