"""ADAPT evaluation pipeline.

Runs independent evaluation episodes for:
  1. the trained PPO policy,
  2. a random policy,
  3. a fixed playbook baseline,
under identical episode conditions (same seeds, same episode length).

All results are measured; nothing is extrapolated. Each evaluation writes a
new folder results/<name>/ with CSV, JSON and a comparison plot, and prints
whether the M3 acceptance criteria hold (evaluation/statistics.py).

Development seeds start at 50000. The final test uses seeds never used for
choosing anything: `--seed 900000`, once per selected policy.
"""

from __future__ import annotations

import argparse
import logging
import sys
import time
from datetime import datetime
from multiprocessing import get_context
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import numpy as np
import torch
import yaml
from stable_baselines3 import PPO

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from environment.actions import ACTION_NAMES  # noqa: E402
from environment.adapt_env import ADAPTDeceptionEnv  # noqa: E402
from environment.attacker_memory import ATTACKER_MODELS  # noqa: E402
from environment.cyberbattle_adapter import PROFILE_NAMES  # noqa: E402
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
from evaluation.statistics import acceptance  # noqa: E402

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


def _job(job: Tuple[str, Optional[str], str, int, int, dict]):
    """Evaluate one policy against one profile in a worker process."""
    name, model_path, profile, episodes, seed, attacker = job
    logging.disable(logging.WARNING)
    torch.set_num_threads(1)
    if model_path is not None:
        policy = SB3PolicyAdapter(PPO.load(model_path, device="cpu"))
    elif name == "random":
        policy = BASELINE_POLICIES[name](seed=seed)
    else:
        policy = BASELINE_POLICIES[name]()
    weights = ADAPTRewardFunction.from_yaml(MODULE_ROOT / "config" / "reward_config.yaml").weights
    env = ADAPTDeceptionEnv(max_steps=60, attacker_steps_per_turn=3, reward_weights=weights, **attacker)
    try:
        return name, profile, run_policy(policy, env, episodes, seed, profile)
    finally:
        env.close()


def evaluate(models: Dict[str, Path], episodes: int, seed: int, workers: int = 4,
             attacker: Optional[dict] = None):
    """records[policy][profile] = episode records, same seeds for every policy."""
    policies = {**{n: str(p) for n, p in models.items()}, **{b: None for b in BASELINE_POLICIES}}
    jobs = [(n, m, p, episodes, seed, attacker or {}) for n, m in policies.items() for p in PROFILE_NAMES]
    records: Dict[str, Dict[str, List[dict]]] = {n: {} for n in policies}
    with get_context("spawn").Pool(workers, maxtasksperchild=1) as pool:
        for name, profile, recs in pool.imap(_job, jobs, chunksize=1):
            records[name][profile] = recs
    return records


def measure_latency(model_path: Path, calls: int = 1000) -> dict:
    from agent.policy import ADAPTPolicy

    policy = ADAPTPolicy(model_path)
    rng = np.random.default_rng(0)
    times = []
    for _ in range(calls + 50):
        observation = rng.random(OBSERVATION_SIZE)
        start = time.perf_counter()
        policy.decide(observation)
        times.append((time.perf_counter() - start) * 1000)
    median, p95 = np.percentile(times[50:], [50, 95])
    return {"median_ms": round(float(median), 3), "p95_ms": round(float(p95), 3)}


def attacker_settings(model_path: Path) -> dict:
    """The attacker model a run was trained with (runs before M3b: v1)."""
    config = Path(model_path).parent / "ppo_config.yaml"
    env = yaml.safe_load(config.read_text(encoding="utf-8"))["environment"] if config.is_file() else {}
    if env.get("attacker_model", "v1") == "v1":
        return {"attacker_model": "v1"}
    return {"attacker_model": env["attacker_model"], "lost_interest": env["lost_interest"]}


def resolve_model(path: Path) -> Tuple[str, Path]:
    """Accept a run folder (models/runs/<run>) or a model zip."""
    path = Path(path)
    if path.is_dir():
        return path.name, path / "adapt_ppo.zip"
    if not path.is_file():
        raise FileNotFoundError(f"Trained model not found: {path}")
    return path.stem, path


def main() -> int:
    parser = argparse.ArgumentParser(description="ADAPT PPO evaluation")
    parser.add_argument("--run", "--model", dest="runs", type=Path, action="append", required=True,
                        help="run folder or model zip; repeat to compare several")
    parser.add_argument("--episodes", type=int, default=100,
                        help="episodes (seeds) per attacker profile, at least 10")
    parser.add_argument("--seed", type=int, default=50000)
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--attacker-model", choices=ATTACKER_MODELS, default=None,
                        help="default: the one the runs were trained with")
    parser.add_argument("--lost-interest", type=float, default=None, help="v2 only (sensitivity test)")
    parser.add_argument("--out", type=Path, default=None, help="new output folder")
    args = parser.parse_args()
    if args.episodes < 10:
        parser.error("--episodes must be at least 10")

    logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")
    out = args.out or MODULE_ROOT / "results" / datetime.now().strftime("eval_%Y%m%d_%H%M%S")

    models = dict(resolve_model(p) for p in args.runs)
    settings = [attacker_settings(p) for p in models.values()]
    if args.attacker_model is None and any(s != settings[0] for s in settings):
        parser.error("runs were trained on different attackers; pass --attacker-model")
    attacker = {"attacker_model": args.attacker_model} if args.attacker_model else dict(settings[0])
    if args.lost_interest is not None:
        attacker["lost_interest"] = args.lost_interest
    out.mkdir(parents=True, exist_ok=False)  # never overwrite a report
    LOGGER.info("Attacker: %s", attacker)
    records = evaluate(models, args.episodes, args.seed, args.workers, attacker)

    per_profile = {n: {p: summarize_episodes(r) for p, r in rows.items()} for n, rows in records.items()}
    summaries = {n: summarize_episodes([e for r in rows.values() for e in r]) for n, rows in records.items()}
    for name, rows in records.items():
        write_csv([e for r in rows.values() for e in r], out / f"episodes_{name}.csv")
    baselines = {b: records[b] for b in BASELINE_POLICIES}
    verdicts = {}
    for name, path in models.items():
        verdicts[name] = acceptance({name: records[name], **baselines}, name)
        verdicts[name]["latency"] = measure_latency(path)
    write_json({
        "episodes_per_profile": args.episodes,
        "attacker_profiles": PROFILE_NAMES,
        "attacker": attacker,
        "first_seed": args.seed,
        "observation_features": OBSERVATION_FEATURES,
        "action_names": {str(k): v for k, v in ACTION_NAMES.items()},
        "acceptance": verdicts,
        "summaries": summaries,
        "per_profile": per_profile,
    }, out / "evaluation.json")
    write_reward_plot(summaries, out / "policy_comparison.png")
    print_report(per_profile, verdicts)
    LOGGER.info("Evaluation complete. Results in %s", out)
    return 0


def print_report(per_profile: dict, verdicts: dict) -> None:
    profiles = PROFILE_NAMES
    print("\nMean episode reward per attacker profile")
    print(f"{'policy':34s}" + "".join(f"{p:>22s}" for p in profiles))
    for name, rows in per_profile.items():
        print(f"{name:34s}" + "".join(f"{rows[p]['mean_episode_reward']:22.1f}" for p in profiles))
    for name, v in verdicts.items():
        print(f"\n{name}: {'PASS' if v['passed'] else 'FAIL'}  latency p95 {v['latency']['p95_ms']} ms")
        for base, rows in v["against"].items():
            print(f"  vs {base:15s}" + "  ".join(
                f"{p}: {r['difference']['mean']:+.1f} [{r['difference']['low']:+.1f}, {r['difference']['high']:+.1f}]"
                f"{'*' if r['clearly_better'] else ''}" for p, r in rows.items()))
        print(f"  reward criterion {v['reward_criterion']} {v['profiles_beating_baselines']}"
              f" | SC-4 {v['sc4_criterion']}")
        print("  action mix: " + ", ".join(
            f"{k} {100 * m['difference']:.0f}%{'*' if m['differs'] else ''}" for k, m in v["action_mix"].items()))
        for p in profiles:
            dist = per_profile[name][p]["action_distribution"]
            total = max(sum(dist.values()), 1)
            print(f"    {p:22s} " + ", ".join(
                f"{ACTION_NAMES[int(k)]}={100 * c / total:.0f}%" for k, c in dist.items() if c))
    print("\n* = separate 95 % CIs do not overlap / action mix differs (SC-4)")


if __name__ == "__main__":
    raise SystemExit(main())
