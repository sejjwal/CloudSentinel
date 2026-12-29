"""Transparent, configurable risk scoring.

This is a heuristic scoring model, not a statistically validated probability.
Formula (v1):

    raw = severity_base
        + sensitivity_points[resource_sensitivity]
        + exposure_points[exposure]
        + round((clamp(confidence, 0, 1) - 0.5) * confidence_weight)
        + frequency_points[event frequency]

    score = clamp(raw, 0, 100)
    final severity = first band whose minimum score <= score

All weights live in ScoringConfig so they can be reviewed and tuned.
"""

from __future__ import annotations

from dataclasses import dataclass, field

SEVERITY_BASE_POINTS: dict[str, int] = {
    "Critical": 90,
    "High": 70,
    "Medium": 50,
    "Low": 30,
    "Informational": 10,
}

SENSITIVITY_POINTS: dict[str, int] = {
    "low": 0,
    "medium": 3,
    "high": 6,
    "critical": 10,
}

EXPOSURE_POINTS: dict[str, int] = {
    "none": 0,
    "internal": 2,
    "authenticated": 4,
    "public": 10,
}

# (minimum frequency, points). Checked from highest threshold down.
FREQUENCY_POINTS: tuple[tuple[int, int], ...] = ((10, 10), (5, 6), (2, 3))

# (minimum score, severity label). Checked from highest threshold down.
SEVERITY_BANDS: tuple[tuple[int, str], ...] = (
    (95, "Critical"),
    (75, "High"),
    (50, "Medium"),
    (25, "Low"),
    (0, "Informational"),
)

SCORING_VERSION = "1.0"


@dataclass(frozen=True)
class ScoringConfig:
    severity_points: dict[str, int] = field(default_factory=lambda: dict(SEVERITY_BASE_POINTS))
    sensitivity_points: dict[str, int] = field(default_factory=lambda: dict(SENSITIVITY_POINTS))
    exposure_points: dict[str, int] = field(default_factory=lambda: dict(EXPOSURE_POINTS))
    frequency_points: tuple[tuple[int, int], ...] = FREQUENCY_POINTS
    confidence_weight: int = 20
    severity_bands: tuple[tuple[int, str], ...] = SEVERITY_BANDS


DEFAULT_SCORING_CONFIG = ScoringConfig()


@dataclass(frozen=True)
class RiskResult:
    score: int
    severity: str
    factors: dict


def severity_from_score(score: int, config: ScoringConfig | None = None) -> str:
    cfg = config or DEFAULT_SCORING_CONFIG
    for minimum, label in cfg.severity_bands:
        if score >= minimum:
            return label
    return "Informational"


def _frequency_adjustment(frequency: int, config: ScoringConfig) -> int:
    for minimum, points in config.frequency_points:
        if frequency >= minimum:
            return points
    return 0


def score_detection(
    severity: str,
    sensitivity: str,
    exposure: str,
    confidence: float,
    frequency: int = 1,
    config: ScoringConfig | None = None,
) -> RiskResult:
    """Score one detection and return score, final severity and factors."""
    cfg = config or DEFAULT_SCORING_CONFIG

    if severity not in cfg.severity_points:
        raise ValueError(f"Unknown severity: {severity!r}")
    if sensitivity not in cfg.sensitivity_points:
        raise ValueError(f"Unknown resource sensitivity: {sensitivity!r}")
    if exposure not in cfg.exposure_points:
        raise ValueError(f"Unknown exposure level: {exposure!r}")
    if frequency < 1:
        raise ValueError("frequency must be at least 1")

    clamped_confidence = min(1.0, max(0.0, float(confidence)))
    confidence_adjustment = int(round((clamped_confidence - 0.5) * cfg.confidence_weight))
    frequency_adjustment = _frequency_adjustment(int(frequency), cfg)

    severity_base = cfg.severity_points[severity]
    sensitivity_points = cfg.sensitivity_points[sensitivity]
    exposure_points = cfg.exposure_points[exposure]

    raw_score = (
        severity_base
        + sensitivity_points
        + exposure_points
        + confidence_adjustment
        + frequency_adjustment
    )
    score = max(0, min(100, raw_score))
    final_severity = severity_from_score(score, cfg)

    factors = {
        "scoring_version": SCORING_VERSION,
        "severity_base": {"label": severity, "points": severity_base},
        "resource_sensitivity": {"level": sensitivity, "points": sensitivity_points},
        "exposure": {"level": exposure, "points": exposure_points},
        "confidence": {
            "value": clamped_confidence,
            "weight": cfg.confidence_weight,
            "adjustment": confidence_adjustment,
        },
        "frequency": {"count": int(frequency), "adjustment": frequency_adjustment},
        "raw_score": raw_score,
        "clamped_score": score,
        "final_severity": final_severity,
    }
    return RiskResult(score=score, severity=final_severity, factors=factors)
