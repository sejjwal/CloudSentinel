"""Load clearly labelled synthetic demo data. Never used in live mode."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

SAMPLE_DATA_DIR = Path(__file__).resolve().parents[3] / "sample_data"
CLOUDTRAIL_FILE = "cloudtrail_demo.json"
GUARDDUTY_FILE = "guardduty_demo.json"
IAM_FILE = "iam_demo.json"
S3_FILE = "s3_demo.json"
CLOUDTRAIL_CONFIG_FILE = "cloudtrail_config_demo.json"
DEMO_LABEL = "DEMO DATA"


class DemoDataError(RuntimeError):
    """Raised when a demo fixture file is missing or invalid."""


def _load_file(filename: str) -> dict[str, Any]:
    path = SAMPLE_DATA_DIR / filename
    if not path.is_file():
        raise DemoDataError(f"Demo fixture not found: {path}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise DemoDataError(f"Demo fixture is not valid JSON: {filename}") from exc
    if not isinstance(data, dict):
        raise DemoDataError(f"Demo fixture must be a JSON object: {filename}")
    label = str(data.get("_label", ""))
    if DEMO_LABEL not in label.upper():
        raise DemoDataError(f"Demo fixture is missing its DEMO DATA label: {filename}")
    return data


def load_demo_cloudtrail_records() -> list[dict[str, Any]]:
    data = _load_file(CLOUDTRAIL_FILE)
    records = data.get("events")
    if not isinstance(records, list):
        raise DemoDataError("cloudtrail_demo.json must contain an 'events' list")
    return records


def load_demo_guardduty_findings() -> list[dict[str, Any]]:
    data = _load_file(GUARDDUTY_FILE)
    findings = data.get("findings")
    if not isinstance(findings, list):
        raise DemoDataError("guardduty_demo.json must contain a 'findings' list")
    return findings


def load_demo_iam_snapshot() -> dict[str, Any]:
    data = _load_file(IAM_FILE)
    if not isinstance(data.get("users"), list) or not isinstance(data.get("roles"), list):
        raise DemoDataError("iam_demo.json must contain 'users' and 'roles' lists")
    return data


def load_demo_s3_snapshot() -> dict[str, Any]:
    data = _load_file(S3_FILE)
    if not isinstance(data.get("buckets"), list):
        raise DemoDataError("s3_demo.json must contain a 'buckets' list")
    return data


def load_demo_cloudtrail_config_snapshot() -> dict[str, Any]:
    data = _load_file(CLOUDTRAIL_CONFIG_FILE)
    if not isinstance(data.get("trails"), list):
        raise DemoDataError("cloudtrail_config_demo.json must contain a 'trails' list")
    return data
