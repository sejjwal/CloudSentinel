"""Parse raw CloudTrail records into the internal normalised event format."""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from typing import Any

from pydantic import BaseModel

_SENSITIVE_KEY = re.compile(
    r"(password|secret|token|credential|authorization|private.?key|session.?key)", re.IGNORECASE
)
_MAX_DEPTH = 8
_MAX_STRING = 4000
_MAX_LIST = 200


class EventParseError(ValueError):
    """Raised when a CloudTrail record cannot be normalised."""


def sanitize(value: Any, depth: int = 0) -> Any:
    """Redact secret-looking keys and limit size before values are stored."""
    if depth > _MAX_DEPTH:
        return "[TRUNCATED]"
    if isinstance(value, dict):
        clean: dict[str, Any] = {}
        for key, item in value.items():
            text_key = str(key)
            if _SENSITIVE_KEY.search(text_key):
                clean[text_key] = "[REDACTED]"
            else:
                clean[text_key] = sanitize(item, depth + 1)
        return clean
    if isinstance(value, (list, tuple)):
        return [sanitize(item, depth + 1) for item in list(value)[:_MAX_LIST]]
    if isinstance(value, str):
        return value[:_MAX_STRING]
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return str(value)[:_MAX_STRING]


def parse_timestamp(value: Any) -> datetime:
    """Parse ISO-8601 text, epoch numbers or datetime objects to UTC."""
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, (int, float)) and not isinstance(value, bool):
        parsed = datetime.fromtimestamp(value, tz=timezone.utc)
    elif isinstance(value, str):
        text = value.strip()
        if not text:
            raise EventParseError("timestamp is empty")
        try:
            parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError as exc:
            raise EventParseError(f"invalid timestamp: {text!r}") from exc
    else:
        raise EventParseError("timestamp is missing or has an unsupported type")
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def service_from_source(event_source: str) -> str:
    source = (event_source or "").strip().lower()
    if not source:
        return "unknown"
    if source.endswith(".amazonaws.com"):
        source = source[: -len(".amazonaws.com")]
    if source == "signin":
        return "signin"
    return source or "unknown"


class NormalizedCloudEvent(BaseModel):
    event_id: str
    event_time: datetime
    event_name: str
    event_source: str
    aws_service: str
    event_type: str | None = None
    principal_type: str
    principal_arn: str | None = None
    principal_name: str | None = None
    principal_account_id: str | None = None
    recipient_account_id: str | None = None
    source_ip: str | None = None
    user_agent: str | None = None
    aws_region: str | None = None
    request_parameters: Any = None
    response_elements: Any = None
    error_code: str | None = None
    error_message: str | None = None
    success: bool = True
    raw_event: dict[str, Any] | None = None


def _load_record(raw: dict[str, Any] | str) -> dict[str, Any]:
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise EventParseError(f"record is not valid JSON: {exc.msg}") from exc
    if not isinstance(raw, dict):
        raise EventParseError("record must be a JSON object")
    # lookup_events wraps the real event in a CloudTrailEvent JSON string.
    if "CloudTrailEvent" in raw and "eventID" not in raw and "eventName" not in raw:
        inner = raw["CloudTrailEvent"]
        if not isinstance(inner, (str, dict)):
            raise EventParseError("CloudTrailEvent must be JSON text or an object")
        return _load_record(inner)
    return raw


def _optional_str(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def parse_cloudtrail_record(raw: dict[str, Any] | str) -> NormalizedCloudEvent:
    """Normalise one CloudTrail record. Raises EventParseError when unusable."""
    record = _load_record(raw)

    event_id = _optional_str(record.get("eventID") or record.get("EventId"))
    if not event_id:
        raise EventParseError("eventID is missing")

    event_name = _optional_str(record.get("eventName"))
    if not event_name:
        raise EventParseError("eventName is missing")

    if "eventTime" not in record or record.get("eventTime") in (None, ""):
        raise EventParseError("eventTime is missing")
    event_time = parse_timestamp(record["eventTime"])

    event_source = _optional_str(record.get("eventSource")) or "unknown"
    identity = record.get("userIdentity")
    if not isinstance(identity, dict):
        identity = {}

    principal_type = _optional_str(identity.get("type")) or "Unknown"
    identity_account = _optional_str(identity.get("accountId"))
    recipient_account = _optional_str(record.get("recipientAccountId")) or identity_account

    principal_arn = _optional_str(identity.get("arn"))
    principal_name = _optional_str(identity.get("userName"))

    if principal_type == "Root":
        if not principal_arn and identity_account:
            principal_arn = f"arn:aws:iam::{identity_account}:root"
        principal_name = "root"
    elif principal_type == "AssumedRole":
        session_issuer = identity.get("sessionIssuer")
        if isinstance(session_issuer, dict):
            principal_name = principal_name or _optional_str(session_issuer.get("userName"))
        if not principal_name and principal_arn:
            principal_name = principal_arn.rsplit("/", 1)[-1]
    elif not principal_name:
        principal_name = _optional_str(identity.get("principalId"))

    error_code = _optional_str(record.get("errorCode"))
    error_message = _optional_str(record.get("errorMessage"))
    source_ip = _optional_str(record.get("sourceIPAddress"))
    user_agent = _optional_str(record.get("userAgent"))
    region = _optional_str(record.get("awsRegion"))

    request_parameters = record.get("requestParameters")
    response_elements = record.get("responseElements")

    return NormalizedCloudEvent(
        event_id=event_id,
        event_time=event_time,
        event_name=event_name,
        event_source=event_source,
        aws_service=service_from_source(event_source),
        event_type=_optional_str(record.get("eventType")),
        principal_type=principal_type,
        principal_arn=principal_arn,
        principal_name=principal_name,
        principal_account_id=identity_account,
        recipient_account_id=recipient_account,
        source_ip=source_ip,
        user_agent=user_agent[:1024] if user_agent else None,
        aws_region=region,
        request_parameters=sanitize(request_parameters) if request_parameters is not None else None,
        response_elements=(
            sanitize(response_elements) if response_elements is not None else None
        ),
        error_code=error_code,
        error_message=error_message,
        success=not (error_code or error_message),
        raw_event=sanitize(record),
    )
