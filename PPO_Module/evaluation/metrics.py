"""Evaluation metrics and report generation for ADAPT."""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Dict, List

import numpy as np


def summarize_episodes(episodes: List[dict]) -> Dict[str, object]:
    """Aggregate per-episode records into summary metrics."""
    if not episodes:
        return {}

    rewards = [e["total_reward"] for e in episodes]
    lengths = [e["steps"] for e in episodes]
    decoy_rate = [e["decoy_interaction_rate"] for e in episodes]
    detections = [e["detections"] for e in episodes]
    information_gain = [e["information_gain"] for e in episodes]
    invalid = [e["invalid_actions"] for e in episodes]
    attacker_progress = [e["attacker_owned_nodes"] for e in episodes]

    all_action_counts = np.zeros(6, dtype=int)
    for e in episodes:
        all_action_counts += np.asarray(e["action_counts"], dtype=int)

    return {
        "episodes": len(episodes),
        "mean_episode_reward": float(np.mean(rewards)),
        "std_episode_reward": float(np.std(rewards)),
        "min_episode_reward": float(np.min(rewards)),
        "max_episode_reward": float(np.max(rewards)),
        "mean_episode_length": float(np.mean(lengths)),
        "mean_decoy_interaction_rate": float(np.mean(decoy_rate)),
        "total_detections": int(np.sum(detections)),
        "episodes_with_detection": int(np.sum(d > 0 for d in detections)),
        "mean_information_gain": float(np.mean(information_gain)),
        "total_invalid_actions": int(np.sum(invalid)),
        "mean_attacker_owned_nodes": float(np.mean(attacker_progress)),
        "action_distribution": {
            str(i): int(all_action_counts[i]) for i in range(6)
        },
    }


def write_csv(episodes: List[dict], path) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(episodes[0].keys()))
        writer.writeheader()
        writer.writerows(episodes)


def write_json(payload: dict, path) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def write_reward_plot(all_summaries: Dict[str, dict], path) -> None:
    """Bar chart of mean episode reward per policy (matplotlib)."""
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    names = list(all_summaries.keys())
    means = [all_summaries[n]["mean_episode_reward"] for n in names]
    stds = [all_summaries[n]["std_episode_reward"] for n in names]

    figure, axis = plt.subplots(figsize=(6, 4))
    axis.bar(names, means, yerr=stds, capsize=4)
    axis.set_ylabel("mean episode reward")
    axis.set_title("ADAPT policy comparison")
    figure.tight_layout()

    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    figure.savefig(path)
    plt.close(figure)
