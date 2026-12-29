import pytest

from app.detections.risk import (
    DEFAULT_SCORING_CONFIG,
    ScoringConfig,
    score_detection,
    severity_from_score,
)


def test_documented_formula_case() -> None:
    result = score_detection(
        severity="High",
        sensitivity="medium",
        exposure="public",
        confidence=0.75,
        frequency=5,
    )
    # 70 (High) + 3 (medium) + 10 (public) + 5 (confidence) + 6 (frequency 5-9) = 94
    assert result.score == 94
    assert result.severity == "High"
    factors = result.factors
    assert factors["severity_base"] == {"label": "High", "points": 70}
    assert factors["resource_sensitivity"] == {"level": "medium", "points": 3}
    assert factors["exposure"] == {"level": "public", "points": 10}
    assert factors["confidence"]["adjustment"] == 5
    assert factors["frequency"] == {"count": 5, "adjustment": 6}
    assert factors["raw_score"] == 94
    assert factors["clamped_score"] == 94
    assert factors["final_severity"] == "High"


def test_high_components_clamp_to_100_and_promote_severity() -> None:
    result = score_detection(
        severity="Critical",
        sensitivity="critical",
        exposure="public",
        confidence=0.9,
        frequency=10,
    )
    # 90 + 10 + 10 + 8 + 10 = 128 -> clamped to 100
    assert result.factors["raw_score"] == 128
    assert result.score == 100
    assert result.severity == "Critical"


def test_lowest_components_and_negative_confidence_clamp_to_zero() -> None:
    result = score_detection(
        severity="Informational",
        sensitivity="low",
        exposure="none",
        confidence=0.0,
        frequency=1,
    )
    # 10 + 0 + 0 - 10 + 0 = 0
    assert result.score == 0
    assert result.severity == "Informational"
    assert result.factors["confidence"]["adjustment"] == -10


def test_low_severity_example() -> None:
    result = score_detection(
        severity="Low",
        sensitivity="low",
        exposure="internal",
        confidence=0.4,
        frequency=1,
    )
    # 30 + 0 + 2 - 2 + 0 = 30
    assert result.score == 30
    assert result.severity == "Low"


def test_confidence_is_clamped_between_zero_and_one() -> None:
    high = score_detection("Medium", "low", "none", 5.0, 1)
    low = score_detection("Medium", "low", "none", -3.0, 1)
    assert high.factors["confidence"]["value"] == 1.0
    assert high.factors["confidence"]["adjustment"] == 10
    assert low.factors["confidence"]["value"] == 0.0
    assert low.factors["confidence"]["adjustment"] == -10


@pytest.mark.parametrize(
    ("score", "expected"),
    [
        (100, "Critical"),
        (95, "Critical"),
        (94, "High"),
        (75, "High"),
        (74, "Medium"),
        (50, "Medium"),
        (49, "Low"),
        (25, "Low"),
        (24, "Informational"),
        (0, "Informational"),
    ],
)
def test_severity_band_boundaries(score: int, expected: str) -> None:
    assert severity_from_score(score) == expected


def test_frequency_adjustment_thresholds() -> None:
    def score_with(frequency: int) -> int:
        return score_detection("High", "low", "none", 0.5, frequency).score

    assert score_with(1) == 70
    assert score_with(2) == 73
    assert score_with(4) == 73
    assert score_with(5) == 76
    assert score_with(9) == 76
    assert score_with(10) == 80
    result = score_detection("High", "low", "none", 0.5, 25)
    assert result.factors["frequency"] == {"count": 25, "adjustment": 10}


def test_scoring_config_is_configurable() -> None:
    default = score_detection("High", "medium", "none", 0.7, 1)
    assert default.score == 77  # 70 + 3 + 0 + 4

    custom = ScoringConfig(
        sensitivity_points={"low": 0, "medium": 10, "high": 20, "critical": 30},
        confidence_weight=40,
    )
    changed = score_detection("High", "medium", "none", 0.7, 1, config=custom)
    # 70 + 10 + 0 + round(0.2 * 40 = 8) = 88
    assert changed.score == 88
    assert changed.severity == "High"
    assert changed.factors["confidence"]["weight"] == 40


def test_scoring_config_with_custom_bands() -> None:
    config = ScoringConfig(severity_bands=((70, "Critical"), (0, "Low")))
    result = score_detection("High", "low", "none", 0.5, 1, config=config)
    assert result.score == 70
    assert result.severity == "Critical"


@pytest.mark.parametrize(
    "kwargs",
    [
        {"severity": "Severe", "sensitivity": "low", "exposure": "none", "confidence": 0.5},
        {"severity": "High", "sensitivity": "extreme", "exposure": "none", "confidence": 0.5},
        {"severity": "High", "sensitivity": "low", "exposure": "world", "confidence": 0.5},
        {"severity": "High", "sensitivity": "low", "exposure": "none", "confidence": 0.5, "frequency": 0},
    ],
)
def test_invalid_inputs_raise_value_error(kwargs: dict) -> None:
    with pytest.raises(ValueError):
        score_detection(**kwargs)


def test_default_config_is_not_mutated_by_results() -> None:
    score_detection("High", "medium", "public", 0.75, 5)
    assert DEFAULT_SCORING_CONFIG.confidence_weight == 20
    assert DEFAULT_SCORING_CONFIG.severity_points["High"] == 70
