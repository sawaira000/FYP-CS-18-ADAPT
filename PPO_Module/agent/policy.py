"""Policy-level interface for other ADAPT modules.

This module exposes a stable, validated inference surface:

    input  -> normalized ADAPT observation vector (12 features, [0,1])
    output -> action decision dict (id, name, probability, metadata)

It performs the validation and normalization that the backend will need
later and is the ONLY interface other modules should use.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Optional

import numpy as np
from stable_baselines3 import PPO

from environment.action_mapper import ACTION_NAMES
from environment.observation_builder import OBSERVATION_FEATURES, OBSERVATION_SIZE

MODEL_VERSION = "1.0.0"

LOGGER = logging.getLogger(__name__)


class ADAPTPolicy:
    """Serves a trained PPO policy for structured action decisions."""

    def __init__(self, model_path, model_version: str = MODEL_VERSION):
        self.model_path = Path(model_path)
        if not Path(str(self.model_path)).with_suffix(".zip").exists() and not self.model_path.exists():
            raise FileNotFoundError(
                f"Trained model not found: {self.model_path}. Train first."
            )
        self.model = PPO.load(str(self.model_path), device="cpu")
        self.model_version = model_version

    # ------------------------------------------------------------------

    @staticmethod
    def validate_observation(observation) -> np.ndarray:
        """Validate and normalize a raw observation into model input."""
        vector = np.asarray(observation, dtype=np.float32).flatten()

        if vector.shape != (OBSERVATION_SIZE,):
            raise ValueError(
                f"Observation must contain exactly {OBSERVATION_SIZE} features "
                f"(expected order: {OBSERVATION_FEATURES}); got shape {vector.shape}."
            )
        if not np.all(np.isfinite(vector)):
            raise ValueError("Observation contains non-finite values.")
        if np.any(vector < 0.0) or np.any(vector > 1.0):
            raise ValueError("Observation values must lie in [0, 1].")
        return vector

    def decide(self, observation, deterministic: bool = True) -> dict:
        """Infer an ADAPT action for the given observation.

        Returns a structured decision:
        {
            "action_id": int,
            "action_name": str,
            "policy_probability": float,
            "model_version": str,
            "metadata": {"deterministic": bool, "feature_names": [...]},
        }
        """
        vector = self.validate_observation(observation)
        action, _ = self.model.predict(vector, deterministic=deterministic)
        action_id = int(action)

        probabilities = self._probabilities(vector)
        return {
            "action_id": action_id,
            "action_name": ACTION_NAMES[action_id],
            "policy_probability": float(probabilities[action_id]),
            "model_version": self.model_version,
            "metadata": {
                "deterministic": deterministic,
                "feature_names": OBSERVATION_FEATURES,
            },
        }

    def _probabilities(self, vector: np.ndarray) -> np.ndarray:
        obs = vector.reshape(1, -1)
        observation_tensor = self.model.policy.obs_to_tensor(obs)[0]
        distribution = self.model.policy.get_distribution(observation_tensor)
        return distribution.distribution.probs.detach().cpu().numpy().flatten()
