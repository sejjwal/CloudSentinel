"""Read-only GuardDuty finding collector."""

from __future__ import annotations

from typing import Any

from app.aws.client import get_aws_client
from app.core.config import get_settings

_FINDING_BATCH = 50


def fetch_guardduty_findings(
    *,
    max_findings: int | None = None,
    client: Any | None = None,
) -> list[dict[str, Any]]:
    """Return raw GuardDuty findings for every detector in the configured region.

    Uses list_detectors, list_findings and get_findings only. Findings marked
    archived are skipped because they are no longer active threats.
    """
    settings = get_settings()
    api = client or get_aws_client("guardduty", settings)
    limit = max_findings if max_findings is not None else settings.guardduty_max_findings

    detector_ids = []
    params = {}
    while True:
        response = api.list_detectors(**params)
        detector_ids.extend(response.get("DetectorIds", []))
        if not response.get("NextToken"):
            break
        params = {"NextToken": response["NextToken"]}
    findings: list[dict[str, Any]] = []

    for detector_id in detector_ids:
        next_token: str | None = None
        while len(findings) < limit:
            params: dict[str, Any] = {
                "DetectorId": detector_id,
                "FindingCriteria": {"Criterion": {"service.archived": {"Eq": ["false"]}}},
                "SortCriteria": {"AttributeName": "severity", "OrderBy": "DESC"},
                "MaxResults": _FINDING_BATCH,
            }
            if next_token:
                params["NextToken"] = next_token
            try:
                page = api.list_findings(**params)
            except Exception as exc:  # moto-compatible fallback for older SDK shapes
                if "MaxResults" not in str(exc):
                    raise
                params.pop("MaxResults", None)
                page = api.list_findings(**params)

            finding_ids = page.get("FindingIds", [])
            for start in range(0, len(finding_ids), _FINDING_BATCH):
                chunk = finding_ids[start : start + _FINDING_BATCH]
                response = api.get_findings(DetectorId=detector_id, FindingIds=chunk)
                findings.extend(response.get("Findings", []))
                if len(findings) >= limit:
                    break

            next_token = page.get("NextToken")
            if not next_token:
                break

    return findings[:limit]
