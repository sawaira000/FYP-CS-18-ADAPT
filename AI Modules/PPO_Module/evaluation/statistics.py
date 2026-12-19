"""Statistics for the M3 acceptance checks (NumPy only).

The unit of analysis is the EPISODE. Steps inside one episode are not
independent, so a chi-square test on pooled steps would call even a 1 %
difference significant.
"""

from __future__ import annotations

from itertools import combinations
from typing import Dict, List, Sequence

import numpy as np

MIN_PROFILES = 2           # criteria must hold on at least this many profiles
SC4_ALPHA = 0.05           # family-wise (Bonferroni over profile pairs)
SC4_MIN_DIFFERENCE = 0.10  # total variation: share of actions that differ


def t_critical_95(n: int) -> float:
    """Two-sided 95 % t quantile for n samples (Cornish-Fisher; error < 0.001 for n >= 10)."""
    if n < 10:
        raise ValueError("at least 10 episodes (seeds) are required")
    z, df = 1.959964, n - 1
    return (z + (z**3 + z) / (4 * df) + (5 * z**5 + 16 * z**3 + 3 * z) / (96 * df**2)
            + (3 * z**7 + 19 * z**5 + 17 * z**3 - 15 * z) / (384 * df**3))


def mean_ci(values: Sequence[float]) -> Dict[str, float]:
    v = np.asarray(values, dtype=float)
    half = t_critical_95(len(v)) * v.std(ddof=1) / np.sqrt(len(v))
    return {"mean": float(v.mean()), "low": float(v.mean() - half), "high": float(v.mean() + half)}


def compare_rewards(a: Sequence[float], b: Sequence[float]) -> dict:
    """a vs b on the same seeds: separate CIs (acceptance rule) and the paired difference."""
    if len(a) != len(b):
        raise ValueError("paired comparison needs the same seeds for both policies")
    return {
        "difference": mean_ci(np.asarray(a, float) - np.asarray(b, float)),
        "clearly_better": mean_ci(a)["low"] > mean_ci(b)["high"],
    }


def action_mix_test(a: np.ndarray, b: np.ndarray, permutations: int = 5000, seed: int = 0) -> dict:
    """Episode-level permutation test. a, b: (episodes, actions) action shares per episode."""
    pooled = np.vstack([a, b])
    k = len(a)

    def tv(x, y):
        return float(np.abs(x.mean(0) - y.mean(0)).sum() / 2)

    observed = tv(a, b)
    rng = np.random.default_rng(seed)
    hits = 0
    for _ in range(permutations):
        order = rng.permutation(len(pooled))
        hits += tv(pooled[order[:k]], pooled[order[k:]]) >= observed - 1e-12
    return {"difference": observed, "p_value": (hits + 1) / (permutations + 1)}


def acceptance(records: Dict[str, Dict[str, List[dict]]], policy: str,
               baselines: Sequence[str] = ("random", "fixed"),
               permutations: int = 5000) -> dict:
    """M3 criteria for one policy. records[policy][profile] = episode records."""
    profiles = list(records[policy])

    def rewards(name, profile):
        return [e["total_reward"] for e in records[name][profile]]

    against = {
        b: {p: compare_rewards(rewards(policy, p), rewards(b, p)) for p in profiles}
        for b in records if b != policy
    }
    shares = {
        p: np.array([np.asarray(e["action_counts"]) / max(e["steps"], 1) for e in records[policy][p]])
        for p in profiles
    }
    pairs = list(combinations(profiles, 2))
    mix = {}
    for p, q in pairs:
        result = action_mix_test(shares[p], shares[q], permutations)
        result["differs"] = bool(result["p_value"] < SC4_ALPHA / len(pairs)
                                 and result["difference"] >= SC4_MIN_DIFFERENCE)
        mix[f"{p} vs {q}"] = result
    # the SAME profiles must beat every baseline
    good = [p for p in profiles if all(against[b][p]["clearly_better"] for b in baselines)]
    reward_ok = len(good) >= MIN_PROFILES
    sc4_ok = any(m["differs"] for m in mix.values())
    return {
        "reward": {p: mean_ci(rewards(policy, p)) for p in profiles},
        "against": against,
        "profiles_beating_baselines": good,
        "reward_criterion": reward_ok,
        "action_mix": mix,
        "sc4_criterion": sc4_ok,
        "passed": reward_ok and sc4_ok,
    }
