"""Read-only STS identity helper."""

from __future__ import annotations

from typing import Any

from app.aws.client import get_aws_client


def get_caller_identity(client: Any | None = None) -> dict[str, Any]:
    api = client or get_aws_client("sts")
    return api.get_caller_identity()
