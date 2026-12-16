"""DeceptionDecision: valid and invalid cases, PPO conversion."""

from __future__ import annotations

import pytest
from conftest import assert_invalid
from pydantic import ValidationError

from adapt_core import OBSERVATION_SIZE, DeceptionAction, DeceptionDecision, DecisionStatus

OBS = [0.5] * OBSERVATION_SIZE


@pytest.fixture
def dec_data(sid):
    return {
        "session_id": sid,
        "action": "expose_new_decoy",
        "action_id": 1,
        "policy_probability": 0.7,
        "observation": OBS,
        "model_version": "run_20261208_145027",
    }


def test_valid(dec_data):
    d = DeceptionDecision(**dec_data)
    assert d.action is DeceptionAction.EXPOSE_NEW_DECOY and d.status is DecisionStatus.PENDING


def test_action_id_filled_from_action(dec_data):
    data = dict(dec_data)
    data.pop("action_id")
    assert DeceptionDecision(**data).action_id == 1


@pytest.mark.parametrize(
    "i,name",
    list(
        enumerate(
            [
                "maintain_deception",
                "expose_new_decoy",
                "rotate_fake_credentials",
                "update_fake_documents",
                "change_decoy_service",
                "increase_monitoring",
            ]
        )
    ),
)
def test_action_ids_match_ppo(i, name):
    assert DeceptionAction.from_id(i).value == name and DeceptionAction(name).action_id == i


def test_from_id_out_of_range():
    with pytest.raises(ValueError):
        DeceptionAction.from_id(6)


def test_from_policy(sid):
    result = {
        "action_id": 5,
        "action_name": "increase_monitoring",
        "policy_probability": 0.91,
        "model_version": "run_20261208_145027",
        "metadata": {"deterministic": True, "feature_names": []},
    }
    d = DeceptionDecision.from_policy(result, OBS, session_id=sid, target_decoy="fs-01")
    assert d.action is DeceptionAction.INCREASE_MONITORING and d.target_decoy == "fs-01"


def test_status_change_via_copy(dec_data):
    d = DeceptionDecision(**dec_data)
    with pytest.raises(ValidationError):
        d.status = "applied"
    applied = d.model_copy(update={"status": DecisionStatus.APPLIED})
    assert applied.status is DecisionStatus.APPLIED and applied.decision_id == d.decision_id


def test_action_id_mismatch(dec_data):
    assert_invalid(DeceptionDecision, {**dec_data, "action_id": 3}, contains="does not match")


def test_bad_action(dec_data):
    assert_invalid(DeceptionDecision, {**dec_data, "action": "shutdown_network", "action_id": None}, field="action")
    assert_invalid(DeceptionDecision, {**dec_data, "action_id": 6}, field="action_id")


@pytest.mark.parametrize("obs", [[0.5] * 11, [0.5] * 13, [0.5] * 11 + [1.5], [0.5] * 11 + [-0.1]])
def test_bad_observation(dec_data, obs):
    assert_invalid(DeceptionDecision, {**dec_data, "observation": obs}, field="observation")


def test_bad_probability(dec_data):
    assert_invalid(DeceptionDecision, {**dec_data, "policy_probability": 1.01}, field="policy_probability")


def test_bad_status(dec_data):
    assert_invalid(DeceptionDecision, {**dec_data, "status": "done"}, field="status")
