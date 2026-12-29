from datetime import datetime, timezone
from typing import TYPE_CHECKING

from sqlalchemy import (
    JSON,
    Boolean,
    CheckConstraint,
    DateTime,
    Float,
    ForeignKey,
    Index,
    String,
    Text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.database import Base
from app.models.enums import ALERT_STATUS_VALUES, SEVERITY_VALUES, AlertStatus

if TYPE_CHECKING:
    from app.models.incident import InvestigationNote
    from app.models.telemetry import CloudEvent, GuardDutyFinding
    from app.models.user import User


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _check(column: str, values: list[str], name: str) -> CheckConstraint:
    joined = ", ".join(f"'{value}'" for value in values)
    return CheckConstraint(f"{column} IN ({joined})", name=name)


class DetectionRule(Base):
    __tablename__ = "detection_rules"

    id: Mapped[int] = mapped_column(primary_key=True)
    rule_id: Mapped[str] = mapped_column(String(16), unique=True, nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    category: Mapped[str] = mapped_column(String(64), nullable=False, default="general")
    default_severity: Mapped[str] = mapped_column(String(16), nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow
    )
    __table_args__ = (_check("default_severity", SEVERITY_VALUES, "ck_rules_severity"),)


class Alert(Base):
    __tablename__ = "alerts"
    __table_args__ = (
        _check("severity", SEVERITY_VALUES, "ck_alerts_severity"),
        _check("status", ALERT_STATUS_VALUES, "ck_alerts_status"),
        CheckConstraint(
            "cloud_event_id IS NOT NULL OR guardduty_finding_id IS NOT NULL",
            name="ck_alerts_has_source",
        ),
        Index("ix_alerts_status_severity", "status", "severity"),
        Index("ix_alerts_created_at", "created_at"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    dedup_key: Mapped[str] = mapped_column(String(256), unique=True, nullable=False)
    rule_id: Mapped[str] = mapped_column(
        ForeignKey("detection_rules.rule_id", ondelete="RESTRICT"), nullable=False, index=True
    )
    cloud_event_id: Mapped[int | None] = mapped_column(
        ForeignKey("cloud_events.id", ondelete="SET NULL"), nullable=True, index=True
    )
    guardduty_finding_id: Mapped[int | None] = mapped_column(
        ForeignKey("guardduty_findings.id", ondelete="SET NULL"), nullable=True, index=True
    )
    title: Mapped[str] = mapped_column(String(256), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, default="Medium")
    risk_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    confidence: Mapped[float] = mapped_column(Float, nullable=False, default=0.5)
    scoring_factors: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default=AlertStatus.NEW.value)
    assigned_to: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    affected_resource: Mapped[str | None] = mapped_column(String(512), nullable=True)
    detection_reason: Mapped[str] = mapped_column(Text, nullable=False)
    investigation_steps: Mapped[list | None] = mapped_column(JSON, nullable=True)
    resolution: Mapped[str | None] = mapped_column(Text, nullable=True)
    is_demo: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, index=True)
    acknowledged_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow
    )

    rule: Mapped["DetectionRule"] = relationship()
    cloud_event: Mapped["CloudEvent | None"] = relationship()
    guardduty_finding: Mapped["GuardDutyFinding | None"] = relationship()
    assignee: Mapped["User | None"] = relationship()
    status_history: Mapped[list["AlertStatusHistory"]] = relationship(
        back_populates="alert",
        cascade="all, delete-orphan",
        order_by="AlertStatusHistory.id",
    )
    notes: Mapped[list["InvestigationNote"]] = relationship(
        back_populates="alert", cascade="all, delete-orphan"
    )


class AlertStatusHistory(Base):
    __tablename__ = "alert_status_history"

    id: Mapped[int] = mapped_column(primary_key=True)
    alert_id: Mapped[int] = mapped_column(
        ForeignKey("alerts.id", ondelete="CASCADE"), nullable=False, index=True
    )
    from_status: Mapped[str | None] = mapped_column(String(24), nullable=True)
    to_status: Mapped[str] = mapped_column(String(24), nullable=False)
    changed_by: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    note: Mapped[str | None] = mapped_column(Text, nullable=True)
    changed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )

    alert: Mapped["Alert"] = relationship(back_populates="status_history")
