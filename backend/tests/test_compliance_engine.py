from datetime import datetime, timezone

from app.compliance.catalog import (
    CONTROL_MAPPINGS,
    FRAMEWORKS,
    KNOWN_OPERATIONAL_CHECK_IDS,
    KNOWN_POSTURE_CHECK_IDS,
    ControlMapping,
)
from app.compliance.evaluator import (
    OPERATIONAL_CHECK_TITLES,
    OperationalCheckResult,
    RESULT_FAIL,
    RESULT_MANUAL,
    RESULT_PASS,
    evaluate_controls,
    select_mappings,
    summarize_checks,
)
from app.schemas.posture import PostureFindingOut, PostureReportOut, PostureSummaryOut
from app.services.posture import (
    get_cloudtrail_configuration_report,
    get_iam_report,
    get_s3_report,
)

NOW = datetime(2026, 12, 24, 12, 0, tzinfo=timezone.utc)
SEVERITY_KEYS = ("Critical", "High", "Medium", "Low", "Informational")


def passing_ops() -> dict[str, OperationalCheckResult]:
    return {
        key: OperationalCheckResult(title=title, checked=0, failures=())
        for key, title in OPERATIONAL_CHECK_TITLES.items()
    }


def make_report(
    category: str, findings: list[PostureFindingOut] | None = None
) -> PostureReportOut:
    findings = findings or []
    by_severity = {key: 0 for key in SEVERITY_KEYS}
    for finding in findings:
        by_severity[finding.severity] += 1
    return PostureReportOut(
        category=category,
        mode="demo",
        is_demo=True,
        account_id="111122223333",
        region="us-east-1",
        generated_at=NOW,
        summary=PostureSummaryOut(
            checks_evaluated=2,
            checks_passed=2 - len(findings),
            checks_failed=len(findings),
            by_severity=by_severity,
        ),
        findings=findings,
    )


def test_catalog_mapping_covers_known_checks_and_filters() -> None:
    assert [framework.key for framework in FRAMEWORKS] == ["CIS", "NIST", "SOC2"]

    pairs = [(mapping.framework, mapping.control_id) for mapping in CONTROL_MAPPINGS]
    assert len(pairs) == len(set(pairs)) == 30

    posture_ids: set[str] = set()
    operational_ids: set[str] = set()
    for mapping in CONTROL_MAPPINGS:
        assert mapping.framework in {"CIS", "NIST", "SOC2"}
        assert mapping.description
        assert mapping.remediation
        assert mapping.risk_level in SEVERITY_KEYS
        assert mapping.check_keys
        if mapping.source == "posture":
            assert set(mapping.check_keys) <= set(KNOWN_POSTURE_CHECK_IDS)
            posture_ids.update(mapping.check_keys)
        elif mapping.source == "operations":
            assert set(mapping.check_keys) <= set(KNOWN_OPERATIONAL_CHECK_IDS)
            operational_ids.update(mapping.check_keys)
        else:
            raise AssertionError(f"Unexpected source: {mapping.source}")
    assert posture_ids == set(KNOWN_POSTURE_CHECK_IDS)
    assert operational_ids == set(KNOWN_OPERATIONAL_CHECK_IDS)

    assert len(select_mappings()) == 30
    assert len(select_mappings(scope="posture")) == 26
    operations = select_mappings(scope="operations")
    assert len(operations) == 4
    assert {mapping.framework for mapping in operations} == {"NIST", "SOC2"}
    assert len(select_mappings(scope="posture", frameworks=["NIST"])) == 9
    assert len(select_mappings(frameworks=["SOC2", "CIS"])) == 19
    assert select_mappings(scope="operations", frameworks=["CIS"]) == []


def test_evaluator_pass_fail_manual_and_operational_aggregation() -> None:
    posture_mapping = ControlMapping(
        framework="NIST",
        control_id="AC-3",
        description="Access enforcement",
        check_keys=("S3-001", "S3-002"),
        risk_level="High",
        remediation="Block public access.",
        source="posture",
    )
    finding = PostureFindingOut(
        check_id="S3-001",
        category="s3",
        title="Block Public Access is not fully enabled",
        resource="bucket-a",
        resource_type="S3 bucket",
        severity="High",
        description="Synthetic finding for the evaluator test.",
        evidence={"block_public_access": False},
        remediation="Enable all four settings.",
    )

    failed = evaluate_controls(
        [posture_mapping],
        posture_reports={"s3": make_report("s3", [finding])},
        evaluated_at=NOW,
    )[0]
    assert failed.result == RESULT_FAIL
    assert failed.check_key == "S3-001,S3-002"
    assert failed.evidence["failed_check_ids"] == ["S3-001"]
    assert failed.evidence["reports"]["s3"]["mode"] == "demo"
    assert failed.evidence["reports"]["s3"]["checks_failed"] == 1
    checks = {item["check_id"]: item for item in failed.evidence["checks"]}
    assert checks["S3-001"] == {
        "check_id": "S3-001",
        "result": "Fail",
        "failed_findings": 1,
        "sample": [
            {
                "resource": "bucket-a",
                "severity": "High",
                "title": "Block Public Access is not fully enabled",
            }
        ],
    }
    assert checks["S3-002"] == {
        "check_id": "S3-002",
        "result": "Pass",
        "failed_findings": 0,
        "sample": [],
    }

    passed = evaluate_controls(
        [posture_mapping], posture_reports={"s3": make_report("s3")}, evaluated_at=NOW
    )[0]
    assert passed.result == RESULT_PASS
    assert passed.evidence["failed_check_ids"] == []
    assert all(item["result"] == RESULT_PASS for item in passed.evidence["checks"])

    unavailable = evaluate_controls([posture_mapping], evaluated_at=NOW)[0]
    assert unavailable.result == RESULT_MANUAL
    assert unavailable.evidence["verification_status"] == "unavailable"

    ops_mapping = ControlMapping(
        framework="NIST",
        control_id="IR-4",
        description="Incident handling",
        check_keys=("INCIDENT-001", "INCIDENT-002"),
        risk_level="High",
        remediation="Document incident work.",
        source="operations",
    )
    ops = passing_ops()
    ops_pass = evaluate_controls(
        [ops_mapping], operational_checks=ops, evaluated_at=NOW
    )[0]
    assert ops_pass.result == RESULT_PASS
    assert ops_pass.evidence["source"] == "operations"
    assert ops_pass.evidence["failed_check_ids"] == []

    failure = {
        "incident_id": 4,
        "reference": "INC-000004",
        "title": "Open incident",
        "status": "Detection",
        "notes": 0,
    }
    ops["INCIDENT-001"] = OperationalCheckResult(
        title=OPERATIONAL_CHECK_TITLES["INCIDENT-001"],
        checked=2,
        failures=(failure,),
    )
    ops_failed = evaluate_controls(
        [ops_mapping], operational_checks=ops, evaluated_at=NOW
    )[0]
    assert ops_failed.result == RESULT_FAIL
    assert ops_failed.evidence["failed_check_ids"] == ["INCIDENT-001"]
    ops_checks = {item["check_id"]: item for item in ops_failed.evidence["checks"]}
    assert ops_checks["INCIDENT-001"]["checked"] == 2
    assert ops_checks["INCIDENT-001"]["failed"] == 1
    assert ops_checks["INCIDENT-001"]["failures"] == [failure]
    assert ops_checks["INCIDENT-002"]["result"] == RESULT_PASS
    assert ops_checks["INCIDENT-002"]["failed"] == 0

    manual_mapping = ControlMapping(
        framework="NIST",
        control_id="IR-8",
        description="Incident response plan",
        check_keys=("INCIDENT-001",),
        risk_level="Medium",
        remediation="Review the plan each year.",
        source="operations",
        automated=False,
    )
    manual = evaluate_controls(
        [manual_mapping], operational_checks=ops, evaluated_at=NOW
    )[0]
    assert manual.result == RESULT_MANUAL
    assert manual.automated is False
    assert "automated" in manual.evidence["note"].lower()


def test_demo_evidence_maps_all_controls_and_builds_summary() -> None:
    reports = {
        "iam": get_iam_report(mode="demo"),
        "s3": get_s3_report(mode="demo"),
        "cloudtrail": get_cloudtrail_configuration_report(mode="demo"),
    }
    iam_root = next(
        finding for finding in reports["iam"].findings if finding.check_id == "IAM-001"
    )
    ops = passing_ops()
    ops["ALERT-001"] = OperationalCheckResult(
        title=OPERATIONAL_CHECK_TITLES["ALERT-001"],
        checked=12,
        failures=(
            {
                "alert_id": 1,
                "rule_id": "RULE-001",
                "title": "Root account activity",
                "severity": "Critical",
                "status": "New",
            },
        ),
    )

    checks = evaluate_controls(
        CONTROL_MAPPINGS,
        posture_reports=reports,
        operational_checks=ops,
        evaluated_at=NOW,
    )
    assert len(checks) == 30
    by_key = {(check.framework, check.control_id): check for check in checks}

    cis_root = by_key[("CIS", "1.05")]
    assert cis_root.check_key == "IAM-001"
    assert cis_root.result == RESULT_FAIL
    assert cis_root.risk_level == "Critical"
    assert cis_root.evidence["source"] == "posture"
    assert cis_root.evidence["failed_check_ids"] == ["IAM-001"]
    assert cis_root.evidence["checks"][0]["sample"][0] == {
        "resource": iam_root.resource,
        "severity": iam_root.severity,
        "title": iam_root.title,
    }

    cis_trail = by_key[("CIS", "3.01")]
    assert cis_trail.check_key == "CT-001,CT-002"
    assert cis_trail.result == RESULT_FAIL
    assert set(cis_trail.evidence["failed_check_ids"]) == {"CT-001", "CT-002"}

    posture_results = [
        check for check in checks if check.evidence["source"] == "posture"
    ]
    assert len(posture_results) == 26
    assert all(check.result == RESULT_FAIL for check in posture_results)

    au6 = by_key[("NIST", "AU-6")]
    assert au6.result == RESULT_FAIL
    assert au6.evidence["failed_check_ids"] == ["ALERT-001"]
    au6_checks = {item["check_id"]: item for item in au6.evidence["checks"]}
    assert au6_checks["ALERT-001"]["checked"] == 12
    assert au6_checks["ALERT-001"]["failed"] == 1
    assert au6_checks["ALERT-001"]["failures"][0]["alert_id"] == 1
    assert au6_checks["ALERT-002"]["result"] == RESULT_PASS
    assert au6_checks["ALERT-002"]["failed"] == 0
    assert by_key[("NIST", "IR-4")].result == RESULT_PASS
    assert by_key[("SOC2", "CC7.3")].result == RESULT_FAIL
    assert by_key[("SOC2", "CC7.4")].result == RESULT_PASS

    summary = summarize_checks(checks)
    assert summary["frameworks"] == ["CIS", "NIST", "SOC2"]
    assert summary["total"] == 30
    assert summary["passed"] == 2
    assert summary["failed"] == 28
    assert summary["manual"] == 0
    assert summary["pass_rate"] == 6.7
    assert [
        (
            item["key"],
            item["total"],
            item["passed"],
            item["failed"],
            item["pass_rate"],
        )
        for item in summary["by_framework"]
    ] == [
        ("CIS", 11, 0, 11, 0.0),
        ("NIST", 11, 1, 10, 9.1),
        ("SOC2", 8, 1, 7, 12.5),
    ]
    assert summary["failed_by_risk_level"] == {
        "Critical": 5,
        "High": 12,
        "Medium": 9,
        "Low": 2,
        "Informational": 0,
    }
    assert summarize_checks([])["pass_rate"] == 0.0
