"""Tests for the ADAPT Gymnasium environment (real CyberBattleSim)."""

import numpy as np
import pytest
from gymnasium.utils.env_checker import check_env

from environment.adapt_env import ADAPTDeceptionEnv
from environment.observation_builder import OBSERVATION_SIZE


@pytest.fixture(scope="module")
def env():
    environment = ADAPTDeceptionEnv(
        max_steps=8, attacker_steps_per_turn=2, seed=42
    )
    yield environment
    environment.close()


def test_spaces(env):
    assert env.action_space.n == 6
    assert env.observation_space.shape == (OBSERVATION_SIZE,)
    assert env.observation_space.dtype == np.float32


def test_reset(env):
    observation, info = env.reset(seed=42)
    assert observation.shape == (OBSERVATION_SIZE,)
    assert env.observation_space.contains(observation)
    assert info["exposed_decoys"] == 0
    assert info["monitoring_level"] == 0


def test_step_all_actions(env):
    env.reset(seed=42)
    for action in range(6):
        observation, reward, terminated, truncated, info = env.step(action)
        assert observation.shape == (OBSERVATION_SIZE,)
        assert env.observation_space.contains(observation)
        assert isinstance(reward, float)
        assert isinstance(terminated, bool)
        assert isinstance(truncated, bool)
        assert "action_name" in info
        assert "reward_events" in info


def test_invalid_action_raises(env):
    env.reset(seed=42)
    with pytest.raises(ValueError):
        env.step(99)


def test_expose_then_pool_exhaustion(env):
    env.reset(seed=42)
    # expose 4 times -> success, 5th -> invalid action recorded
    outcomes = [env.step(1) for _ in range(5)]
    rewards = [o[1] for o in outcomes]
    # the 5th exposure must fail (pool exhausted): invalid_action penalty
    events = outcomes[-1][4]["reward_events"]
    assert events["invalid_action"] == 1
    assert all(r < 10 for r in rewards)


def test_episode_truncation():
    environment = ADAPTDeceptionEnv(
        max_steps=3, attacker_steps_per_turn=1, seed=42
    )
    environment.reset(seed=42)
    for _ in range(3):
        observation, reward, terminated, truncated, info = environment.step(0)
    assert truncated is True
    environment.close()


def test_gymnasium_compatibility():
    environment = ADAPTDeceptionEnv(
        max_steps=5, attacker_steps_per_turn=1, seed=42
    )
    check_env(environment, warn=True)
    environment.close()


def test_later_episodes_are_reproducible():
    """Only the first reset is seeded by SB3; the following ones must still repeat."""
    def play():
        env = ADAPTDeceptionEnv(max_steps=5, attacker_profiles=["random", "data_thief"])
        env.reset(seed=3)
        out = []
        for _ in range(3):
            _, info = env.reset()
            out.append((info["attacker_profile"], [round(env.step(1)[1], 6) for _ in range(5)]))
        env.close()
        return out

    first = play()
    assert first == play()
    assert first[0] != first[1] or first[1] != first[2]
