"""Stable-Baselines3 PPO agent for the ADAPT environment.

The agent is independent of the dashboard/backend. It exposes a small
surface (train / save / load / predict) that the ADAPT backend will call
later through `agent.predict` and `agent/policy.py`.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Optional, Tuple

import numpy as np
from stable_baselines3 import PPO
from stable_baselines3.common.env_checker import check_env

from environment.adapt_env import ADAPTDeceptionEnv

LOGGER = logging.getLogger(__name__)


class ADAPTPPOAgent:
    """Reusable PPO agent wrapper around SB3."""

    def __init__(
        self,
        env: Optional[ADAPTDeceptionEnv] = None,
        learning_rate: float = 3e-4,
        n_steps: int = 256,
        batch_size: int = 64,
        n_epochs: int = 10,
        gamma: float = 0.99,
        gae_lambda: float = 0.95,
        clip_range: float = 0.2,
        ent_coef: float = 0.01,
        vf_coef: float = 0.5,
        max_grad_norm: float = 0.5,
        device: str = "cpu",
        seed: int = 42,
        max_episode_steps: int = 60,
        attacker_steps_per_turn: int = 3,
        reward_weights: Optional[dict] = None,
        verbose: int = 1,
    ):
        self.seed = seed
        self.env = env or ADAPTDeceptionEnv(
            max_steps=max_episode_steps,
            attacker_steps_per_turn=attacker_steps_per_turn,
            seed=seed,
            reward_weights=reward_weights,
        )

        self.model = PPO(
            policy="MlpPolicy",
            env=self.env,
            learning_rate=learning_rate,
            n_steps=n_steps,
            batch_size=batch_size,
            n_epochs=n_epochs,
            gamma=gamma,
            gae_lambda=gae_lambda,
            clip_range=clip_range,
            ent_coef=ent_coef,
            vf_coef=vf_coef,
            max_grad_norm=max_grad_norm,
            verbose=verbose,
            device=device,
            seed=seed,
        )

    # ------------------------------------------------------------------

    def validate_environment(self) -> bool:
        """Run the Gymnasium env checker against the ADAPT environment."""
        check_env(self.env, warn=True)
        return True

    def train(self, total_timesteps: int, callbacks=None, tb_log_name: str = "ADAPT_PPO"):
        self.model.learn(
            total_timesteps=total_timesteps,
            callback=callbacks,
            tb_log_name=tb_log_name,
            progress_bar=False,
        )

    def save(self, path) -> Path:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        self.model.save(str(target))
        return Path(str(target) + ".zip")

    def load(self, path, device: str = "cpu") -> None:
        self.model = PPO.load(str(path), env=self.env, device=device)

    @classmethod
    def load_only(cls, path, device: str = "cpu") -> PPO:
        """Load a trained policy without an environment (inference only)."""
        return PPO.load(str(path), device=device)

    def predict(
        self, observation: np.ndarray, deterministic: bool = True
    ) -> Tuple[int, float]:
        """Return (action_id, policy_probability)."""
        action, _states = self.model.predict(observation, deterministic=deterministic)
        action_id = int(action)
        probabilities = self.policy_probabilities(observation)
        return action_id, float(probabilities[action_id])

    def policy_probabilities(self, observation: np.ndarray) -> np.ndarray:
        """Distribution over the 6 ADAPT actions for an observation."""
        obs = np.asarray(observation, dtype=np.float32).reshape(1, -1)
        observation_tensor = self.model.policy.obs_to_tensor(obs)[0]
        distribution = self.model.policy.get_distribution(observation_tensor)
        return distribution.distribution.probs.detach().cpu().numpy().flatten()

    def close(self) -> None:
        self.env.close()
