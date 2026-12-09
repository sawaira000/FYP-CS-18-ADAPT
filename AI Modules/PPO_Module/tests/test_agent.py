"""Tests for PPO agent initialization, prediction, save and load."""

import numpy as np
import pytest

from agent.ppo_agent import ADAPTPPOAgent
from environment.adapt_env import ADAPTDeceptionEnv
from environment.observation_builder import OBSERVATION_SIZE


@pytest.fixture(scope="module")
def agent(tmp_path_factory):
    env = ADAPTDeceptionEnv(
        max_steps=5, attacker_steps_per_turn=1, seed=42
    )
    agent = ADAPTPPOAgent(
        env=env, n_steps=16, batch_size=16, seed=42, device="cpu"
    )
    yield agent
    agent.close()


def test_environment_validation(agent):
    assert agent.validate_environment() is True


def test_prediction_shape(agent):
    observation = np.zeros(OBSERVATION_SIZE, dtype=np.float32)
    action_id, probability = agent.predict(observation, deterministic=True)
    assert 0 <= action_id <= 5
    assert 0.0 <= probability <= 1.0


def test_policy_probabilities_sum_to_one(agent):
    observation = np.full(OBSERVATION_SIZE, 0.5, dtype=np.float32)
    probabilities = agent.policy_probabilities(observation)
    assert probabilities.shape == (6,)
    assert probabilities.sum() == pytest.approx(1.0)


def test_save_and_load(agent, tmp_path):
    path = tmp_path / "test_model"
    saved = agent.save(path)
    assert saved.exists()

    observation = np.random.default_rng(1).random(
        OBSERVATION_SIZE
    ).astype(np.float32)
    action_before, _ = agent.predict(observation)

    agent.load(str(path))
    action_after, _ = agent.predict(observation)

    assert action_before == action_after
