"""Acceptance statistics: known answers and the failure cases that motivated them."""

import numpy as np
import pytest
from evaluation.statistics import acceptance, action_mix_test, compare_rewards, mean_ci, t_critical_95


@pytest.mark.parametrize("n, expected", [(10, 2.2622), (30, 2.0452), (100, 1.9842)])
def test_t_quantile(n, expected):
    assert t_critical_95(n) == pytest.approx(expected, abs=1e-3)


def test_too_few_seeds_rejected():
    with pytest.raises(ValueError):
        mean_ci([1.0] * 9)


def test_clearly_better_needs_separate_intervals():
    rng = np.random.default_rng(0)
    base = rng.normal(100, 10, 50)
    assert compare_rewards(base + 20, base)["clearly_better"]
    assert not compare_rewards(base + 1, base)["clearly_better"]
    with pytest.raises(ValueError):
        compare_rewards(base, base[:-1])


def test_action_mix_detects_difference_and_not_noise():
    rng = np.random.default_rng(1)
    a = rng.dirichlet([8, 1, 1], 60)
    assert action_mix_test(a, rng.dirichlet([1, 8, 1], 60), 500)["p_value"] < 0.01
    assert action_mix_test(a, a.copy(), 500)["p_value"] == 1.0


def _records(rewards, mixes):
    return {p: [{"total_reward": r + i % 5, "steps": 60, "action_counts": mixes[p]} for i in range(30)]
            for p, r in rewards.items()}


@pytest.mark.parametrize("second_mix, sc4", [([30, 30, 0, 0, 0, 0], True), ([59, 1, 0, 0, 0, 0], False)])
def test_acceptance_requires_a_material_action_difference(second_mix, sc4):
    """A consistent 1-2 % difference is 'significant' but is not adaptation."""
    same = {"a": [60, 0, 0, 0, 0, 0], "b": [60, 0, 0, 0, 0, 0]}
    records = {
        "ppo": _records({"a": 50, "b": 50}, {**same, "b": second_mix}),
        "random": _records({"a": 10, "b": 10}, same),
        "fixed": _records({"a": 20, "b": 20}, same),
    }
    result = acceptance(records, "ppo", permutations=500)
    assert result["reward_criterion"] and result["sc4_criterion"] is sc4
    assert result["passed"] is sc4
    records["fixed"] = _records({"a": 20, "b": 60}, same)  # beats fixed on one profile only
    assert not acceptance(records, "ppo", permutations=500)["reward_criterion"]
