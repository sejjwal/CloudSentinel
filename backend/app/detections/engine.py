"""Detection engine: seed rules, evaluate them and persist alerts."""

from __future__ import annotations

from dataclasses import dataclass, field

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.database import ensure_outer_transaction
from app.detections.base import DetectionContext, RuleMatch
from app.detections.risk import ScoringConfig, score_detection
from app.detections.rules import get_rules
from app.models.detection import Alert, AlertStatusHistory, DetectionRule
from app.models.enums import AlertStatus


@dataclass
class DetectionRunSummary:
    mode: str
    is_demo: bool
    rules_evaluated: int = 0
    matches_total: int = 0
    alerts_created: int = 0
    duplicates: int = 0
    per_rule: dict[str, int] = field(default_factory=dict)


def seed_rules(db: Session, *, commit: bool = True) -> int:
    """Insert missing detection rules and refresh their metadata.

    The enabled flag is kept as configured by an administrator. Returns the
    number of rule definitions.
    """
    existing = {row.rule_id: row for row in db.query(DetectionRule).all()}
    rules = get_rules()
    for rule in rules:
        row = existing.get(rule.rule_id)
        if row is None:
            db.add(
                DetectionRule(
                    rule_id=rule.rule_id,
                    name=rule.name,
                    description=rule.description,
                    category=rule.category,
                    default_severity=rule.default_severity,
                    enabled=True,
                )
            )
        else:
            row.name = rule.name
            row.description = rule.description
            row.category = rule.category
            row.default_severity = rule.default_severity
    if commit:
        db.commit()
    else:
        db.flush()
    return len(rules)


def _dedup_key(match: RuleMatch) -> str | None:
    if match.event is not None:
        return f"{match.rule_id}:event:{match.event.id}"
    if match.finding is not None:
        return f"{match.rule_id}:finding:{match.finding.id}"
    return None


def run_detections(
    db: Session,
    *,
    mode: str | None = None,
    config: ScoringConfig | None = None,
    commit: bool = True,
) -> DetectionRunSummary:
    """Evaluate all enabled rules and create alerts for new matches.

    Running twice does not duplicate alerts: each alert has a unique key built
    from the rule ID and the source event or finding ID.
    """
    settings = get_settings()
    current_mode = mode or settings.mode
    is_demo = current_mode == "demo"

    ensure_outer_transaction(db)
    seed_rules(db, commit=False)
    enabled = {row.rule_id: row.enabled for row in db.query(DetectionRule).all()}

    ctx = DetectionContext(
        db=db,
        is_demo=is_demo,
        auth_failure_threshold=settings.detection_auth_failure_threshold,
        auth_failure_window_minutes=settings.detection_auth_failure_window_minutes,
        unusual_min_principal_events=settings.detection_unusual_min_principal_events,
        unusual_max_ip_occurrences=settings.detection_unusual_max_ip_occurrences,
        new_user_grant_window_minutes=settings.detection_new_user_grant_window_minutes,
    )
    summary = DetectionRunSummary(mode=current_mode, is_demo=is_demo)

    for rule in get_rules():
        if not enabled.get(rule.rule_id, True):
            continue
        summary.rules_evaluated += 1
        matches = rule.evaluate(ctx)
        summary.per_rule[rule.rule_id] = len(matches)
        summary.matches_total += len(matches)

        for match in matches:
            key = _dedup_key(match)
            if not key:
                continue
            exists = db.query(Alert.id).filter(Alert.dedup_key == key).first()
            if exists is not None:
                summary.duplicates += 1
                continue

            risk = score_detection(
                severity=match.severity,
                sensitivity=match.sensitivity,
                exposure=match.exposure,
                confidence=match.confidence,
                frequency=match.frequency,
                config=config,
            )
            alert = Alert(
                dedup_key=key,
                rule_id=match.rule_id,
                cloud_event_id=match.event.id if match.event is not None else None,
                guardduty_finding_id=match.finding.id if match.finding is not None else None,
                title=match.title[:250],
                description=match.description,
                severity=risk.severity,
                risk_score=float(risk.score),
                confidence=match.confidence,
                scoring_factors=risk.factors,
                status=AlertStatus.NEW.value,
                affected_resource=(match.affected_resource or "")[:500] or None,
                detection_reason=match.detection_reason,
                investigation_steps=match.investigation_steps,
                is_demo=is_demo,
            )
            alert.status_history.append(
                AlertStatusHistory(
                    from_status=None,
                    to_status=AlertStatus.NEW.value,
                    note="Alert created by the detection engine.",
                )
            )
            try:
                with db.begin_nested():
                    db.add(alert)
                    db.flush()
                summary.alerts_created += 1
            except IntegrityError:
                summary.duplicates += 1

    if commit:
        db.commit()
    else:
        db.flush()
    return summary
