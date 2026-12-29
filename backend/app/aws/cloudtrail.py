"""Read-only CloudTrail management event collector."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from app.aws.client import get_aws_client
from app.core.config import get_settings


def fetch_cloudtrail_events(
    *,
    days: int | None = None,
    max_events: int | None = None,
    client: Any | None = None,
    now: datetime | None = None,
) -> list[dict[str, Any]]:
    """Return raw CloudTrail lookup_events records for the configured region.

    Only the LookupEvents read API is used. LookupEvents covers management
    events in one region for the last 90 days.
    """
    settings = get_settings()
    api = client or get_aws_client("cloudtrail", settings)
    end = now or datetime.now(timezone.utc)
    window_days = days if days is not None else settings.ingestion_window_days
    limit = max_events if max_events is not None else settings.cloudtrail_max_events
    start = end - timedelta(days=window_days)

    paginator = api.get_paginator("lookup_events")
    records: list[dict[str, Any]] = []
    for page in paginator.paginate(
        StartTime=start,
        EndTime=end,
        PaginationConfig={"MaxItems": limit, "PageSize": 50},
    ):
        records.extend(page.get("Events", []))
        if len(records) >= limit:
            break
    return records[:limit]
