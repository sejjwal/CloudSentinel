from datetime import datetime, timezone

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class AwsAccount(Base):
    __tablename__ = "aws_accounts"

    id: Mapped[int] = mapped_column(primary_key=True)
    account_id: Mapped[str] = mapped_column(String(12), unique=True, nullable=False, index=True)
    alias: Mapped[str | None] = mapped_column(String(128), nullable=True)
    region: Mapped[str] = mapped_column(String(32), nullable=False, default="us-east-1")
    mode: Mapped[str] = mapped_column(String(8), nullable=False, default="demo")
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    is_demo: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    last_cloudtrail_sync_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    last_guardduty_sync_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow
    )

    cloud_events: Mapped[list["CloudEvent"]] = relationship(back_populates="account")
    findings: Mapped[list["GuardDutyFinding"]] = relationship(back_populates="account")


class CloudEvent(Base):
    """Normalised CloudTrail management event."""

    __tablename__ = "cloud_events"
    __table_args__ = (
        UniqueConstraint("event_id", name="uq_cloud_events_event_id"),
        Index("ix_cloud_events_event_name_time", "event_name", "event_time"),
        Index("ix_cloud_events_account_time", "account_id", "event_time"),
        Index("ix_cloud_events_principal_time", "principal_arn", "event_time"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    account_id: Mapped[int] = mapped_column(
        ForeignKey("aws_accounts.id", ondelete="CASCADE"), nullable=False, index=True
    )
    event_id: Mapped[str] = mapped_column(String(128), nullable=False)
    event_time: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    event_name: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    event_source: Mapped[str] = mapped_column(String(128), nullable=False, default="unknown")
    aws_service: Mapped[str] = mapped_column(String(64), nullable=False, default="unknown", index=True)
    event_type: Mapped[str | None] = mapped_column(String(64), nullable=True)
    principal_type: Mapped[str | None] = mapped_column(String(64), nullable=True)
    principal_arn: Mapped[str | None] = mapped_column(String(512), nullable=True, index=True)
    principal_name: Mapped[str | None] = mapped_column(String(256), nullable=True)
    principal_account_id: Mapped[str | None] = mapped_column(String(12), nullable=True)
    source_ip: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    user_agent: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    aws_region: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    request_parameters: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    response_elements: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    error_code: Mapped[str | None] = mapped_column(String(128), nullable=True)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    success: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, index=True)
    is_demo: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, index=True)
    raw_event: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    ingested_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )

    account: Mapped["AwsAccount"] = relationship(back_populates="cloud_events")


class GuardDutyFinding(Base):
    """Normalised GuardDuty finding."""

    __tablename__ = "guardduty_findings"
    __table_args__ = (
        UniqueConstraint("finding_id", name="uq_guardduty_findings_finding_id"),
        Index("ix_guardduty_findings_type_label", "finding_type", "severity_label"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    account_id: Mapped[int] = mapped_column(
        ForeignKey("aws_accounts.id", ondelete="CASCADE"), nullable=False, index=True
    )
    finding_id: Mapped[str] = mapped_column(String(128), nullable=False)
    detector_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    region: Mapped[str | None] = mapped_column(String(32), nullable=True)
    finding_type: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(512), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    severity: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    severity_label: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="ACTIVE", index=True)
    resource_type: Mapped[str | None] = mapped_column(String(128), nullable=True)
    resource_id: Mapped[str | None] = mapped_column(String(512), nullable=True)
    affected_resources: Mapped[list | None] = mapped_column(JSON, nullable=True)
    first_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    aws_created_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    aws_updated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    is_demo: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, index=True)
    raw_finding: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    ingested_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )

    account: Mapped["AwsAccount"] = relationship(back_populates="findings")
