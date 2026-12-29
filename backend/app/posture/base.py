"""Shared helpers for posture analyzers.

Analyzers are pure functions over a configuration snapshot. They never call
AWS and never modify anything. Each failed check produces one finding with
evidence and a recommended human remediation.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from app.schemas.posture import PostureCategory, PostureFindingOut, Severity

SEVERITY_ORDER: tuple[Severity, ...] = ("Critical", "High", "Medium", "Low", "Informational")


def parse_datetime(value: Any) -> datetime | None:
    """Parse an ISO-8601 string or datetime into an aware UTC datetime."""
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        parsed = value
    else:
        text = str(value).strip()
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        try:
            parsed = datetime.fromisoformat(text)
        except ValueError:
            return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def age_days(earlier: Any, later: Any) -> int | None:
    """Return whole days between two timestamps, or None when either is unusable."""
    start = parse_datetime(earlier)
    end = parse_datetime(later)
    if start is None or end is None:
        return None
    return (end - start).days


def iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def load_document(document: Any) -> dict[str, Any]:
    """Return a policy document as a dict. Accepts JSON strings or dicts."""
    if isinstance(document, dict):
        return document
    if isinstance(document, str):
        try:
            parsed = json.loads(document)
        except json.JSONDecodeError:
            return {}
        return parsed if isinstance(parsed, dict) else {}
    return {}


def policy_statements(document: Any) -> list[dict[str, Any]]:
    statements = load_document(document).get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]
    if not isinstance(statements, list):
        return []
    return [item for item in statements if isinstance(item, dict)]


def actions_of(statement: dict[str, Any]) -> list[str]:
    return [str(item) for item in as_list(statement.get("Action")) if item is not None]


def is_public_principal(principal: Any) -> bool:
    """True when a policy principal is '*' or {'AWS': '*'}."""
    if principal == "*":
        return True
    if isinstance(principal, dict):
        return any(str(item) == "*" for item in as_list(principal.get("AWS")))
    return False


def wildcard_actions(document: Any) -> list[str]:
    """Return wildcard actions allowed by a policy document (for example '*' or 'iam:*')."""
    found: set[str] = set()
    for statement in policy_statements(document):
        if statement.get("Effect") != "Allow":
            continue
        for action in actions_of(statement):
            text = action.strip()
            if text == "*" or text.endswith(":*"):
                found.add(text)
    return sorted(found)


@dataclass
class PostureAccumulator:
    """Collect failures and count passed checks for one analyzer run."""

    findings: list[PostureFindingOut] = field(default_factory=list)
    passed: int = 0

    def pass_check(self) -> None:
        self.passed += 1

    def fail(
        self,
        *,
        check_id: str,
        category: PostureCategory,
        title: str,
        resource: str,
        resource_type: str,
        severity: Severity,
        description: str,
        evidence: dict[str, Any],
        remediation: str,
    ) -> None:
        self.findings.append(
            PostureFindingOut(
                check_id=check_id,
                category=category,
                title=title,
                resource=resource,
                resource_type=resource_type,
                severity=severity,
                description=description,
                evidence=evidence,
                remediation=remediation,
            )
        )

    @property
    def evaluated(self) -> int:
        return self.passed + len(self.findings)

    def by_severity(self) -> dict[str, int]:
        counts: dict[str, int] = {name: 0 for name in SEVERITY_ORDER}
        for finding in self.findings:
            counts[finding.severity] += 1
        return counts
