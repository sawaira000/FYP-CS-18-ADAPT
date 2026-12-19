"""NumPy-only serving of a trained PPO policy (no torch, SB3 or simulator).

`agent/export.py` copies the small policy network (two tanh layers and one
linear layer) into `policy.npz`. Loading uses allow_pickle=False, so the file
cannot run code, and its SHA-256 is checked against the run's manifest first.
Same `decide()` contract as `agent.policy.ADAPTPolicy`.
"""

from __future__ import annotations

import re
from pathlib import Path

import numpy as np
from environment.actions import ACTION_NAMES
from environment.observation_builder import OBSERVATION_FEATURES, OBSERVATION_SIZE, validate_observation

from adapt_core.integrity import verify_file

MODELS_DIR = Path(__file__).resolve().parents[1] / "models"
ACTIVE_RUN = "ACTIVE_RUN"
POLICY_FILE = "policy.npz"
LAYERS = ("hidden1", "hidden2", "action")


class NumpyPolicy:
    def __init__(self, path, model_version: str = "unknown"):
        path = Path(path)
        verify_file(path, path.parent / "MANIFEST.sha256.json")
        with np.load(path, allow_pickle=False) as data:
            if [str(f) for f in data["observation_features"]] != list(OBSERVATION_FEATURES):
                raise ValueError(f"{path}: exported for a different observation layout")
            self._layers = [(data[f"{n}_w"], data[f"{n}_b"]) for n in LAYERS]
        size = OBSERVATION_SIZE
        for weight, bias in self._layers:
            if weight.ndim != 2 or weight.shape[1] != size or bias.shape != (weight.shape[0],):
                raise ValueError(f"{path}: inconsistent layer shapes")
            size = weight.shape[0]
        if size != len(ACTION_NAMES):
            raise ValueError(f"{path}: expected {len(ACTION_NAMES)} actions, got {size}")
        self.model_version = model_version
        self._rng = np.random.default_rng()

    def probabilities(self, observation) -> np.ndarray:
        x = validate_observation(observation)
        for weight, bias in self._layers[:-1]:
            x = np.tanh(weight @ x + bias)
        weight, bias = self._layers[-1]
        logits = (weight @ x + bias).astype(np.float64)
        p = np.exp(logits - logits.max())
        return p / p.sum()

    def decide(self, observation, deterministic: bool = True) -> dict:
        p = self.probabilities(observation)
        action_id = int(p.argmax()) if deterministic else int(self._rng.choice(len(p), p=p))
        return {
            "action_id": action_id,
            "action_name": ACTION_NAMES[action_id],
            "policy_probability": float(p[action_id]),
            "model_version": self.model_version,
            "metadata": {"deterministic": deterministic, "feature_names": list(OBSERVATION_FEATURES)},
        }


def load_active_policy(models_dir: Path = MODELS_DIR) -> NumpyPolicy:
    """Load the run named in models/ACTIVE_RUN (never 'the newest file')."""
    pointer = Path(models_dir) / ACTIVE_RUN
    if not pointer.is_file():
        raise FileNotFoundError(f"no active PPO run: {pointer} does not exist")
    run = pointer.read_text(encoding="utf-8").strip()
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", run):
        raise ValueError(f"{pointer}: invalid run name {run!r}")
    return NumpyPolicy(Path(models_dir) / "runs" / run / POLICY_FILE, model_version=run)
