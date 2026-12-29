"""Pure evaluation of compliance controls from posture and operational evidence.

No AWS calls and no database access happen in this module. The service layer
collects the evidence and stores the result.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from app.compliance.catalog import (
    CONTROL_MAPPINGS,
    FRAMEWORKS,
    ControlMapping,
    posture_category,
)
from app.posture.base import iso
from app.schemas.posture import PostureReportOut

RESULT_PASS = "Pass"
RESULT_FAIL = "Fail"
RESULT_MANUAL = "Manual"

RISK_LEVELS: tuple[str, ...] = ("Critical", "High", "Medium", "Low", "Informational")

OPERATIONAL_CHECK_TITLES: dict[str, str] = {
    "ALERT-001": "Critical and High alerts are triaged",
    "ALERT-002": "Resolved and False Positive alerts have a resolution note",
    "INCIDENT-001": "Open incidents have an investigation note",
    "INCIDENT-002": "Closed incidents have resolution details and a closure time",
}


@dataclass(frozen=True)
class OperationalCheckResult:
    """Result of one alert or incident operational check."""

    title: str
    checked: int
    failures: tuple[dict[str, Any], ...] = ()

    @property
    def failed(self) -> int:
        return len(self.failures)

    @property
    def result(self) -> str:
        return RESULT_FAIL if self.failures else RESULT_PASS


@dataclass(frozen=True)
class EvaluatedCheck:
    """One compliance control mapped to evaluated evidence."""

    framework: str
    control_id: str
    control_description: str
    check_key: str
    automated: bool
    result: str
    risk_level: str
    evidence: dict[str, Any]
    remediation: str | None
    evaluated_at: datetime


def select_mappings(
    *, scope: str = "full", frameworks: Sequence[str] | None = None
) -> list[ControlMapping]:
    """Return catalog mappings that match the scope and framework selection."""
    selected = (
        set(frameworks) if frameworks is not None else {framework.key for framework in FRAMEWORKS}
    )
    return [
        mapping
        for mapping in CONTROL_MAPPINGS
        if mapping.framework in selected and (scope == "full" or mapping.source == scope)
    ]


def _index_posture_failures(
    reports: dict[str, PostureReportOut],
) -> dict[str, list[dict[str, Any]]]:
    failures: dict[str, list[dict[str, Any]]] = {}
    for report in reports.values():
        for finding in report.findings:
            failures.setdefault(finding.check_id, []).append(
                {
                    "resource": finding.resource,
                    "severity": finding.severity,
                    "title": finding.title,
                }
            )
    return failures


def _pass_rate(passed: int, failed: int) -> float:
    automated = passed + failed
    return round(passed / automated * 100, 1) if automated else 0.0


def evaluate_controls(
    mappings: Sequence[ControlMapping],
    *,
    posture_reports: dict[str, PostureReportOut] | None = None,
    operational_checks: dict[str, OperationalCheckResult] | None = None,
    evaluated_at: datetime,
) -> list[EvaluatedCheck]:
    """Evaluate mapped controls from the supplied evidence."""
    reports = posture_reports or {}
    operations = operational_checks or {}
    posture_failures = _index_posture_failures(reports)
    results: list[EvaluatedCheck] = []

    for mapping in mappings:
        check_key = ",".join(mapping.check_keys)
        if not mapping.automated:
            results.append(
                EvaluatedCheck(
                    framework=mapping.framework,
                    control_id=mapping.control_id,
                    control_description=mapping.description,
                    check_key=check_key,
                    automated=False,
                    result=RESULT_MANUAL,
                    risk_level=mapping.risk_level,
                    evidence={
                        "source": mapping.source,
                        "check_ids": list(mapping.check_keys),
                        "note": "No automated evidence source is connected for this control.",
                    },
                    remediation=mapping.remediation,
                    evaluated_at=evaluated_at,
                )
            )
            continue

        if mapping.source == "posture":
            unavailable = [
                posture_category(key) for key in mapping.check_keys
                if posture_category(key) not in reports
                or reports[posture_category(key)].summary.checks_evaluated == 0
            ]
            if unavailable:
                results.append(EvaluatedCheck(
                    framework=mapping.framework, control_id=mapping.control_id,
                    control_description=mapping.description, check_key=check_key,
                    automated=True, result=RESULT_MANUAL, risk_level=mapping.risk_level,
                    evidence={"source": "posture", "verification_status": "unavailable",
                              "unavailable_categories": sorted(set(unavailable)),
                              "note": "Required posture telemetry was unavailable; compliance was not verified."},
                    remediation=mapping.remediation, evaluated_at=evaluated_at,
                ))
                continue
            mapped_checks: list[dict[str, Any]] = []
            failed_ids: list[str] = []
            report_evidence: dict[str, Any] = {}
            for mapped_key in mapping.check_keys:
                findings = posture_failures.get(mapped_key, [])
                mapped_checks.append(
                    {
                        "check_id": mapped_key,
                        "result": RESULT_FAIL if findings else RESULT_PASS,
                        "failed_findings": len(findings),
                        "sample": findings[:5],
                    }
                )
                if findings:
                    failed_ids.append(mapped_key)
                category = posture_category(mapped_key)
                report = reports.get(category)
                if report is not None and category not in report_evidence:
                    report_evidence[category] = {
                        "mode": report.mode,
                        "generated_at": iso(report.generated_at),
                        "checks_evaluated": report.summary.checks_evaluated,
                        "checks_failed": report.summary.checks_failed,
                    }
            evidence: dict[str, Any] = {
                "source": "posture",
                "checks": mapped_checks,
                "failed_check_ids": failed_ids,
                "reports": report_evidence,
            }
            result = RESULT_FAIL if failed_ids else RESULT_PASS
        elif mapping.source == "operations":
            mapped_ops: list[dict[str, Any]] = []
            failed_ops: list[str] = []
            for mapped_key in mapping.check_keys:
                if mapped_key not in operations:
                    raise ValueError(f"Missing operational evidence for {mapped_key!r}.")
                outcome = operations[mapped_key]
                mapped_ops.append(
                    {
                        "check_id": mapped_key,
                        "title": outcome.title,
                        "result": outcome.result,
                        "checked": outcome.checked,
                        "failed": outcome.failed,
                        "failures": list(outcome.failures[:5]),
                    }
                )
                if outcome.failed:
                    failed_ops.append(mapped_key)
            evidence = {
                "source": "operations",
                "checks": mapped_ops,
                "failed_check_ids": failed_ops,
            }
            result = RESULT_FAIL if failed_ops else RESULT_PASS
        else:
            raise ValueError(f"Unknown compliance source: {mapping.source!r}.")

        results.append(
            EvaluatedCheck(
                framework=mapping.framework,
                control_id=mapping.control_id,
                control_description=mapping.description,
                check_key=check_key,
                automated=True,
                result=result,
                risk_level=mapping.risk_level,
                evidence=evidence,
                remediation=mapping.remediation,
                evaluated_at=evaluated_at,
            )
        )

    return results


def summarize_checks(checks: Sequence[EvaluatedCheck]) -> dict[str, Any]:
    """Build the stored assessment summary from evaluated checks."""
    framework_by_key = {framework.key: framework for framework in FRAMEWORKS}
    framework_keys: list[str] = []
    for check in checks:
        if check.framework not in framework_keys:
            framework_keys.append(check.framework)

    by_framework: list[dict[str, Any]] = []
    for key in framework_keys:
        subset = [check for check in checks if check.framework == key]
        passed = sum(1 for check in subset if check.result == RESULT_PASS)
        failed = sum(1 for check in subset if check.result == RESULT_FAIL)
        manual = sum(1 for check in subset if check.result == RESULT_MANUAL)
        by_framework.append(
            {
                "key": key,
                "name": framework_by_key[key].name,
                "total": len(subset),
                "passed": passed,
                "failed": failed,
                "manual": manual,
                "pass_rate": _pass_rate(passed, failed),
            }
        )

    passed = sum(1 for check in checks if check.result == RESULT_PASS)
    failed = sum(1 for check in checks if check.result == RESULT_FAIL)
    manual = sum(1 for check in checks if check.result == RESULT_MANUAL)
    failed_by_risk_level = {level: 0 for level in RISK_LEVELS}
    for check in checks:
        if check.result == RESULT_FAIL and check.risk_level in failed_by_risk_level:
            failed_by_risk_level[check.risk_level] += 1

    return {
        "frameworks": framework_keys,
        "total": len(checks),
        "passed": passed,
        "failed": failed,
        "manual": manual,
        "pass_rate": _pass_rate(passed, failed),
        "by_framework": by_framework,
        "failed_by_risk_level": failed_by_risk_level,
    }
