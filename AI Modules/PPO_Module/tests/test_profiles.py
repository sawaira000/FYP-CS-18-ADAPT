"""Tests for scripted attacker profiles (real CyberBattleSim)."""

from collections import Counter

import pytest

from environment.adapt_env import ADAPTDeceptionEnv
from environment.cyberbattle_adapter import ATTACKER_PROFILES, PROFILE_NAMES


@pytest.fixture(scope="module")
def env():
    environment = ADAPTDeceptionEnv(max_steps=20, attacker_steps_per_turn=3, seed=7,
                                    attacker_profiles=list(PROFILE_NAMES))
    yield environment
    environment.close()


def test_profile_names():
    assert set(PROFILE_NAMES) == set(ATTACKER_PROFILES)
    assert "random" in PROFILE_NAMES
    assert len(PROFILE_NAMES) >= 3  # proposal: adapt to >= 2 behaviour patterns


def test_reset_with_explicit_profile(env):
    for profile in PROFILE_NAMES:
        _, info = env.reset(seed=1, options={"profile": profile})
        assert info["attacker_profile"] == profile


def test_unknown_profile_rejected(env):
    with pytest.raises(ValueError):
        env.reset(seed=1, options={"profile": "no_such_attacker"})


def test_seeded_profile_draw_is_reproducible(env):
    first = [env.reset(seed=s)[1]["attacker_profile"] for s in range(10)]
    second = [env.reset(seed=s)[1]["attacker_profile"] for s in range(10)]
    assert first == second
    assert len(set(first)) > 1


def test_profiles_change_attacker_behaviour(env):
    """credential_harvester should try credential actions more often than
    data_thief, which should go after data more often."""
    counts = {}
    adapter = env.adapter
    for profile in ("credential_harvester", "data_thief"):
        c = Counter()
        for seed in range(3):
            env.reset(seed=100 + seed, options={"profile": profile})
            env.step(1)  # let the attacker act once so more actions are valid
            for _ in range(40):
                c[adapter.action_category(adapter._choose_attacker_action())] += 1
        counts[profile] = c
    cred, data = counts["credential_harvester"], counts["data_thief"]
    assert cred["credential"] / max(sum(cred.values()), 1) > \
        data["credential"] / max(sum(data.values()), 1)
