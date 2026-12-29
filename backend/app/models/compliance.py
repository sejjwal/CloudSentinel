from datetime import datetime, timezone

from sqlalchemy import JSON, Boolean, DateTime, ForeignKey, Index, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class SecurityAssessment(Base):
    __tablename__ = "security_assessments"

    id: Mapped[int] = mapped_column(primary_key=True)
    mode: Mapped[str] = mapped_column(String(8), nullable=False, default="demo")
    scope: Mapped[str] = mapped_column(String(255), nullable=False, default="full")
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="completed")
    summary: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    checks_total: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    checks_passed: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    checks_failed: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    checks_manual: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    created_by: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )

    checks: Mapped[list["ComplianceCheck"]] = relationship(
        back_populates="assessment",
        cascade="all, delete-orphan",
        order_by="ComplianceCheck.id",
    )


class ComplianceCheck(Base):
    __tablename__ = "compliance_checks"
    __table_args__ = (Index("ix_compliance_checks_framework_control", "framework", "control_id"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    assessment_id: Mapped[int] = mapped_column(
        ForeignKey("security_assessments.id", ondelete="CASCADE"), nullable=False, index=True
    )
    framework: Mapped[str] = mapped_column(String(64), nullable=False)
    control_id: Mapped[str] = mapped_column(String(64), nullable=False)
    control_description: Mapped[str] = mapped_column(Text, nullable=False)
    check_key: Mapped[str] = mapped_column(String(128), nullable=False)
    automated: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    result: Mapped[str] = mapped_column(String(32), nullable=False)
    risk_level: Mapped[str] = mapped_column(String(16), nullable=False)
    evidence: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    remediation: Mapped[str | None] = mapped_column(Text, nullable=True)
    evaluated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )

    assessment: Mapped["SecurityAssessment"] = relationship(back_populates="checks")
