"""Classification: valid and invalid cases, LightGBM conversion, risk thresholds."""

from __future__ import annotations

from datetime import timedelta

import pytest
from conftest import assert_invalid

from adapt_core import AttackPhase, Classification, RiskLevel, risk_level_for


@pytest.fixture
def cls_data(sid, window):
    start, end = window
    return {
        "session_id": sid,
        "window_start": start,
        "window_end": end,
        "phase": "lateral_movement",
        "probabilities": {
            "discovery": 0.1,
            "credential_access": 0.2,
            "lateral_movement": 0.6,
            "post_exploitation": 0.1,
        },
        "confidence": 0.6,
        "risk_score": 0.72,
        "risk_level": "HIGH",
        "model_version": "lgbm-adapt4-20261208",
    }


def test_valid(cls_data):
    c = Classification(**cls_data)
    assert c.phase is AttackPhase.LATERAL_MOVEMENT and c.risk_level is RiskLevel.HIGH


def test_from_lightgbm(lgbm_result, sid, window):
    c = Classification.from_lightgbm(
        lgbm_result, session_id=sid, window_start=window[0], window_end=window[1], model_version="2.0"
    )
    assert c.phase is AttackPhase.CREDENTIAL_ACCESS
    assert c.confidence == pytest.approx(0.6123)
    assert c.ad_attack is None


def test_from_lightgbm_with_ad_attack(lgbm_result, sid, window):
    res = {**lgbm_result, "ad_attack": "kerberoasting", "ad_attack_confidence": 0.81}
    c = Classification.from_lightgbm(res, session_id=sid, window_start=window[0], window_end=window[1])
    assert c.ad_attack.name == "kerberoasting" and c.ad_attack.confidence == 0.81


@pytest.mark.parametrize(
    "score,level", [(0.0, "LOW"), (0.2999, "LOW"), (0.3, "MEDIUM"), (0.5999, "MEDIUM"), (0.6, "HIGH"), (1.0, "HIGH")]
)
def test_risk_level_for(score, level):
    assert risk_level_for(score).value == level


def test_risk_level_rounding_tolerance(cls_data):
    # predict.py computes the level from the unrounded score; 0.29996 -> "LOW" but rounds to 0.3
    Classification(**{**cls_data, "risk_score": 0.3, "risk_level": "LOW"})


def test_window_order(cls_data):
    assert_invalid(Classification, {**cls_data, "window_end": cls_data["window_start"]}, contains="window_end")
    assert_invalid(
        Classification,
        {**cls_data, "window_end": cls_data["window_start"] - timedelta(seconds=1)},
        contains="window_end",
    )


def test_probabilities_must_sum_to_one(cls_data):
    probs = {**cls_data["probabilities"], "post_exploitation": 0.5}
    assert_invalid(Classification, {**cls_data, "probabilities": probs}, contains="sum to 1")


def test_probability_out_of_range(cls_data):
    probs = {"lateral_movement": 1.2, "discovery": -0.2}
    assert_invalid(Classification, {**cls_data, "probabilities": probs}, field="probabilities")


def test_unknown_phase_in_probabilities(cls_data):
    probs = {"lateral_movement": 0.6, "exfiltration": 0.4}
    assert_invalid(Classification, {**cls_data, "probabilities": probs}, field="probabilities")


def test_phase_must_be_most_probable(cls_data):
    assert_invalid(Classification, {**cls_data, "phase": "discovery", "confidence": 0.1}, contains="most probable")


def test_phase_missing_from_probabilities(cls_data):
    assert_invalid(Classification, {**cls_data, "phase": "benign", "confidence": 0.6}, contains="missing")


def test_confidence_must_match(cls_data):
    assert_invalid(Classification, {**cls_data, "confidence": 0.9}, contains="confidence")


def test_risk_level_must_match(cls_data):
    assert_invalid(Classification, {**cls_data, "risk_level": "LOW"}, contains="risk_level")
    assert_invalid(Classification, {**cls_data, "risk_level": "CRITICAL"}, field="risk_level")


def test_empty_probabilities(cls_data):
    assert_invalid(Classification, {**cls_data, "probabilities": {}}, field="probabilities")


def test_missing_model_version(cls_data):
    data = dict(cls_data)
    data.pop("model_version")
    assert_invalid(Classification, data, field="model_version")


def test_privilege_escalation_phase_and_old_schema(cls_data):
    """Schema 1.1 (M2): fifth trained phase; records written as 1.0 still load."""
    probs = {"privilege_escalation": 0.6, "post_exploitation": 0.4}
    c = Classification(**{**cls_data, "phase": "privilege_escalation", "probabilities": probs, "confidence": 0.6})
    assert c.phase is AttackPhase.PRIVILEGE_ESCALATION
    assert c.schema_version == "1.1"
    old = Classification(**{**cls_data, "schema_version": "1.0"})
    assert old.schema_version == "1.0"
