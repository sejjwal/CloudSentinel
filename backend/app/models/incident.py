from datetime import datetime, timezone
from typing import TYPE_CHECKING

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    Column,
    DateTime,
    ForeignKey,
    Index,
    String,
    Table,
    Text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.database import Base
from app.models.enums import INCIDENT_STATUS_VALUES, SEVERITY_VALUES, IncidentStatus

if TYPE_CHECKING:
    from app.models.detection import Alert
    from app.models.user import User


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


incident_alerts = Table(
    "incident_alerts",
    Base.metadata,
    Column("incident_id", ForeignKey("incidents.id", ondelete="CASCADE"), primary_key=True),
    Column("alert_id", ForeignKey("alerts.id", ondelete="CASCADE"), primary_key=True),
)


class Incident(Base):
    __tablename__ = "incidents"
    __table_args__ = (
        CheckConstraint(
            "severity IN (" + ", ".join(f"'{value}'" for value in SEVERITY_VALUES) + ")",
            name="ck_incidents_severity",
        ),
        CheckConstraint(
            "status IN (" + ", ".join(f"'{value}'" for value in INCIDENT_STATUS_VALUES) + ")",
            name="ck_incidents_status",
        ),
        Index("ix_incidents_status_severity", "status", "severity"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    reference: Mapped[str] = mapped_column(String(24), unique=True, nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(256), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, default="Medium")
    status: Mapped[str] = mapped_column(
        String(32), nullable=False, default=IncidentStatus.TRIAGE.value
    )
    owner_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    resolution_details: Mapped[str | None] = mapped_column(Text, nullable=True)
    is_demo: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, index=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow
    )
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    owner: Mapped["User | None"] = relationship()
    alerts: Mapped[list["Alert"]] = relationship(
        secondary=incident_alerts, lazy="selectin", order_by="Alert.id"
    )
    timeline: Mapped[list["IncidentTimeline"]] = relationship(
        back_populates="incident",
        cascade="all, delete-orphan",
        order_by="IncidentTimeline.id",
    )
    notes: Mapped[list["InvestigationNote"]] = relationship(
        back_populates="incident", cascade="all, delete-orphan", order_by="InvestigationNote.id"
    )

    @property
    def alert_ids(self) -> list[int]:
        return [alert.id for alert in self.alerts]


class IncidentTimeline(Base):
    __tablename__ = "incident_timeline"

    id: Mapped[int] = mapped_column(primary_key=True)
    incident_id: Mapped[int] = mapped_column(
        ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False, index=True
    )
    event_type: Mapped[str] = mapped_column(String(64), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    actor_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )

    incident: Mapped["Incident"] = relationship(back_populates="timeline")


class InvestigationNote(Base):
    __tablename__ = "investigation_notes"
    __table_args__ = (
        CheckConstraint(
            "alert_id IS NOT NULL OR incident_id IS NOT NULL",
            name="ck_notes_has_parent",
        ),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    alert_id: Mapped[int | None] = mapped_column(
        ForeignKey("alerts.id", ondelete="CASCADE"), nullable=True, index=True
    )
    incident_id: Mapped[int | None] = mapped_column(
        ForeignKey("incidents.id", ondelete="CASCADE"), nullable=True, index=True
    )
    author_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    content: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )

    alert: Mapped["Alert | None"] = relationship(back_populates="notes")
    incident: Mapped["Incident | None"] = relationship(back_populates="notes")
    author: Mapped["User | None"] = relationship()
