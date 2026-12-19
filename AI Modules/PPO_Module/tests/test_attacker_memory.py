"""Attacker model v2: memory, goals, loss of interest; v1 stays as it was."""

import pytest
from environment.action_mapper import (
    CHANGE_DECOY_SERVICE,
    ROTATE_FAKE_CREDENTIALS,
    UPDATE_FAKE_DOCUMENTS,
)
from environment.adapt_env import ADAPTDeceptionEnv
from environment.attacker_memory import GOALS, AttackerMemory
from environment.cyberbattle_adapter import PROFILE_NAMES

MATCHING = {"document": UPDATE_FAKE_DOCUMENTS, "credential": ROTATE_FAKE_CREDENTIALS,
            "service": CHANGE_DECOY_SERVICE}


def make(profile, **kwargs):
    env = ADAPTDeceptionEnv(attacker_model="v2", **kwargs)
    env.reset(seed=1, options={"profile": profile})
    return env


def weight(env, memory):
    a = env.adapter
    return memory.decoy_weight([("adapt_decoy_0", a.environment.get_node("adapt_decoy_0"),
                                 a._service_versions.get("adapt_decoy_0", 0))])


def take_everything(env, memory):
    node = env.adapter.environment.get_node("adapt_decoy_0")
    memory.remember(memory.exploit_key("adapt_decoy_0", v, i) for v, i in node.vulnerabilities.items())
    memory.remember([memory.login_key("adapt_decoy_0", env.adapter._service_versions.get("adapt_decoy_0", 0))])


@pytest.mark.parametrize("goal", list(MATCHING))
def test_only_the_matching_action_restores_interest(goal):
    for action in MATCHING.values():
        env = make("random")
        env.action_mapper.apply(1)
        memory = AttackerMemory(goal, 0.2)
        assert weight(env, memory) == 1.0
        take_everything(env, memory)
        assert weight(env, memory) == 0.2
        assert env.action_mapper.apply(action).success
        assert weight(env, memory) == (1.0 if action == MATCHING[goal] else 0.2)
        env.close()


def test_random_attacker_has_no_goal_and_never_loses_interest():
    env = make("random")
    memory = AttackerMemory(GOALS["random"])
    take_everything(env, memory)
    assert weight(env, memory) == 1.0
    env.close()


@pytest.mark.parametrize("profile", PROFILE_NAMES)
def test_no_identical_decoy_contact_twice(profile, monkeypatch):
    env = make(profile)
    seen = []
    original = env.adapter._memory.remember
    monkeypatch.setattr(env.adapter._memory, "remember", lambda keys: (seen.extend(keys), original(keys)))
    for step in range(40):
        _, _, terminated, _, _ = env.step(1 if step < 4 else 0)
        if terminated:
            break
    assert seen and len(seen) == len(set(seen))
    env.close()


def test_v2_is_reproducible_and_memory_does_not_leak_between_episodes():
    env = make("data_thief")

    def play():
        env.reset(seed=9, options={"profile": "data_thief"})
        return [round(env.step(1 if i < 4 else 3)[1], 6) for i in range(20)]

    assert play() == play()
    env.close()


def test_settings_are_checked():
    with pytest.raises(ValueError):
        ADAPTDeceptionEnv(attacker_model="v3")
    with pytest.raises(ValueError):
        AttackerMemory("document", 1.5)


def test_every_profile_has_a_goal_entry():
    assert set(GOALS) == set(PROFILE_NAMES)


def test_refresh_cycle_uses_all_three_refresh_actions_in_turn():
    from evaluation.baseline import RefreshCyclePolicy

    policy, ready = RefreshCyclePolicy(2), [0.0] * 9 + [1.0, 1.0, 1.0]
    assert policy.act([0.0] * 12) == 1  # sets up first
    actions = [policy.act(ready) for _ in range(12)]
    assert actions[::2] == [0] * 6 and sorted(actions[1::2]) == [2, 2, 3, 3, 4, 4]
