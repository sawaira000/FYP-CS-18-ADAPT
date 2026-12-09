"""Tests for the configurable reward function."""

import pytest

from environment.reward_function import ADAPTRewardFunction, RewardEvents


def test_all_positive_events():
    function = ADAPTRewardFunction()
    reward = function.calculate(
        RewardEvents(
            attacker_engagement=0.5,
            decoy_interactions=2,
            information_gain=3,
            detection=1,
            customer_data=1,
        )
    )
    expected = (
        0.5 * 0.5 + 2 * 0.6 + 3 * 0.15 + 1 * 1.0 + 1 * 0.8
    )
    assert reward == pytest.approx(expected)


def test_all_negative_events():
    function = ADAPTRewardFunction()
    reward = function.calculate(
        RewardEvents(
            unnecessary_action=1,
            repeated_action=1,
            missed_detection=2,
            invalid_action=1,
        )
    )
    expected = -0.4 - 0.3 - 1.0 - 1.0
    assert reward == pytest.approx(expected)


def test_weights_override():
    function = ADAPTRewardFunction(weights={"detection": 2.0})
    assert function.weights["detection"] == 2.0
    # unspecified weights keep defaults
    assert function.weights["decoy_interaction"] == 0.6


def test_zero_events():
    function = ADAPTRewardFunction()
    assert function.calculate(RewardEvents()) == 0.0


def test_yaml_loading(tmp_path):
    config = tmp_path / "reward_config.yaml"
    config.write_text("reward_weights:\n  detection: 0.9\n")
    function = ADAPTRewardFunction.from_yaml(config)
    assert function.weights["detection"] == 0.9


def test_real_asset_compromise_is_penalised():
    function = ADAPTRewardFunction()
    reward = function.calculate(RewardEvents(real_asset_compromise=2))
    assert reward == pytest.approx(2 * -1.5)
    assert reward < 0
