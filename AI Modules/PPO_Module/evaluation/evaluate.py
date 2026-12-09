"""ADAPT evaluation pipeline.

Runs independent evaluation episodes for:
  1. the trained PPO policy,
  2. a random policy,
  3. a fixed playbook baseline,
under identical episode conditions (same seeds, same episode length).

All results are measured; nothing is extrapolated. Reports are written
to results/ as CSV, JSON and a comparison plot.
"""

from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path
from typing import List, Optional

import numpy as np
from stable_baselines3 import PPO

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from environment.actions import ACTION_NAMES  # noqa: E402
from environment.cyberbattle_adapter import PROFILE_NAMES  # noqa: E402
from environment.adapt_env import ADAPTDeceptionEnv  # noqa: E402
from environment.observation_builder import (  # noqa: E402
    OBSERVATION_FEATURES,
    OBSERVATION_SIZE,
)
from environment.reward_function import ADAPTRewardFunction  # noqa: E402
from evaluation.baseline import BASELINE_POLICIES  # noqa: E402
from evaluation.metrics import (  # noqa: E402
    summarize_episodes,
    write_csv,
    write_json,
    write_reward_plot,
)

LOGGER = logging.getLogger(__name__)

MODULE_ROOT = Path(__file__).resolve().parents[1]


def run_policy(policy, env: ADAPTDeceptionEnv, episodes: int, seed: int,
               profile: Optional[str] = None) -> List[dict]:
    """Evaluate one policy on `episodes` independent episodes against one
    attacker profile (same seeds for every policy)."""
    records: List[dict] = []

    for episode in range(episodes):
        episode_seed = seed + episode
        observation, info = env.reset(seed=episode_seed,
                                      options={"profile": profile} if profile else None)

        total_reward = 0.0
        steps = 0
        detections = 0
        invalid_actions = 0
        information_gain = 0
        action_counts = [0] * 6

        terminated = truncated = False
        while not (terminated or truncated):
            action = policy.act(observation)
            action_counts[action] += 1
            observation, reward, terminated, truncated, info = env.step(action)

            total_reward += reward
            steps += 1
            detections += info.get("detections", 0)
            information_gain += info["reward_events"]["information_gain"]
            if not info.get("action_success", True):
                invalid_actions += 1

        decoy_rate = (
            env.episode_decoy_interactions / steps if steps else 0.0
        )
        records.append(
            {
                "attacker_profile": env.adapter.profile,
                "episode": episode + 1,
                "seed": episode_seed,
                "total_reward": round(total_reward, 4),
                "steps": steps,
                "decoy_interaction_rate": round(decoy_rate, 4),
                "detections": detections,
                "information_gain": information_gain,
                "invalid_actions": invalid_actions,
                "attacker_owned_nodes": env.last_turn_result.owned_node_count
                if env.last_turn_result
                else 0,
                "action_counts": action_counts,
            }
        )
        LOGGER.info(
            "episode %d done: reward=%.3f steps=%d detections=%d",
            episode + 1,
            total_reward,
            steps,
            detections,
        )

    return records


class SB3PolicyAdapter:
    """Adapts a loaded SB3 PPO model to the common policy interface."""

    def __init__(self, model):
        self.model = model

    def act(self, observation) -> int:
        action, _ = self.model.predict(observation, deterministic=True)
        return int(action)


def main() -> int:
    parser = argparse.ArgumentParser(description="ADAPT PPO evaluation")
    parser.add_argument("--model", default=None, help="path to trained model zip")
    parser.add_argument("--episodes", type=int, default=20,
                        help="episodes per attacker profile")
    parser.add_argument("--seed", type=int, default=1000)
    args = parser.parse_args()

    logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")
    # CyberBattleSim logs every simulated attacker step at INFO; that floods
    # the console and slows training several times. Keep warnings only.
    for noisy in ("cyberbattle", "environment.action_mapper"):
        logging.getLogger(noisy).setLevel(logging.WARNING)

    model_path = args.model or _latest_model()
    if model_path is None:
        raise FileNotFoundError(
            "No trained model found. Train first: python -m training.train"
        )

    reward_weights = ADAPTRewardFunction.from_yaml(
        MODULE_ROOT / "config" / "reward_config.yaml"
    ).weights

    env = ADAPTDeceptionEnv(
        max_steps=60,
        attacker_steps_per_turn=3,
        reward_weights=reward_weights,
    )

    policies = {
        "ppo": SB3PolicyAdapter(PPO.load(str(model_path), device="cpu")),
        "random": BASELINE_POLICIES["random"](seed=args.seed),
        "fixed": BASELINE_POLICIES["fixed"](),
        "setup_playbook": BASELINE_POLICIES["setup_playbook"](),
    }

    results_dir = MODULE_ROOT / "results"
    all_summaries = {}
    per_profile = {}

    for name, policy in policies.items():
        records = []
        per_profile[name] = {}
        for profile in PROFILE_NAMES:
            LOGGER.info("Evaluating policy %s vs attacker %s", name, profile)
            recs = run_policy(policy, env, args.episodes, args.seed, profile)
            per_profile[name][profile] = summarize_episodes(recs)
            records.extend(recs)
        all_summaries[name] = summarize_episodes(records)
        write_csv(records, results_dir / f"episodes_{name}.csv")

    report = {
        "model": str(model_path),
        "episodes_per_profile": args.episodes,
        "attacker_profiles": PROFILE_NAMES,
        "seed": args.seed,
        "observation_features": OBSERVATION_FEATURES,
        "action_names": {str(k): v for k, v in ACTION_NAMES.items()},
        "summaries": all_summaries,
        "per_profile": per_profile,
    }
    print_profile_table(per_profile)
    write_json(report, results_dir / "evaluation_summary.json")
    write_reward_plot(all_summaries, results_dir / "policy_comparison.png")

    LOGGER.info("Evaluation complete. Results in %s", results_dir)
    env.close()
    return 0


def print_profile_table(per_profile: dict) -> None:
    profiles = list(next(iter(per_profile.values())))
    print("\nMean episode reward per attacker profile")
    print(f"{'policy':16s}" + "".join(f"{p:>22s}" for p in profiles))
    for name, rows in per_profile.items():
        print(f"{name:16s}" + "".join(f"{rows[p]['mean_episode_reward']:22.1f}" for p in profiles))
    print("\nPPO action distribution per attacker profile")
    for p in profiles:
        dist = per_profile["ppo"][p]["action_distribution"]
        total = max(sum(dist.values()), 1)
        txt = ", ".join(f"{ACTION_NAMES[int(k)]}={100 * v / total:.0f}%" for k, v in dist.items() if v)
        print(f"  {p:22s} {txt}")


def _latest_model():
    models_dir = MODULE_ROOT / "models"
    candidates = sorted(models_dir.glob("adapt_ppo_*.zip"), key=lambda p: p.stat().st_mtime)
    return candidates[-1] if candidates else None


if __name__ == "__main__":
    raise SystemExit(main())
