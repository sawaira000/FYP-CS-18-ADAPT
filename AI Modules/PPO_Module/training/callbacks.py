"""Training callbacks for the ADAPT PPO pipeline."""

from __future__ import annotations

import logging
from pathlib import Path

from stable_baselines3.common.callbacks import BaseCallback

LOGGER = logging.getLogger(__name__)


class ADAPTTrainingLogger(BaseCallback):
    """Logs episode-level training metrics to a CSV file.

    Metrics are taken from `infos` produced by the environment: episode
    reward is accumulated by SB3's own monitor; this callback records the
    ADAPT-specific telemetry (decoy exposure, detections, decoy
    interactions).
    """

    def __init__(self, log_path, verbose: int = 0):
        super().__init__(verbose)
        self.log_path = Path(log_path)
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self._file = None

    def _on_training_start(self) -> None:
        self._file = self.log_path.open("w", encoding="utf-8")
        self._file.write(
            "timestep,episode,episode_reward,episode_length,"
            "mean_decoy_interactions,mean_detections\n"
        )
        self.episode_count = 0

    def _on_step(self) -> bool:
        for info in self.locals.get("infos", []):
            if "episode" in info:
                self.episode_count += 1
                episode_info = info["episode"]
                self._file.write(
                    f"{self.num_timesteps},{self.episode_count},"
                    f"{episode_info['r']:.4f},{episode_info['l']},"
                    f"{info.get('decoy_interactions', 0)},"
                    f"{info.get('detections', 0)}\n"
                )
                self._file.flush()
        return True

    def _on_training_end(self) -> None:
        if self._file:
            self._file.close()


class EntropySchedule(BaseCallback):
    """Lower the entropy bonus linearly: explore all actions first, then settle."""

    def __init__(self, start: float, end: float, total_timesteps: int):
        super().__init__()
        self.start, self.end, self.total = start, end, total_timesteps

    def _on_rollout_start(self) -> None:
        progress = min(self.num_timesteps / self.total, 1.0)
        self.model.ent_coef = self.start + (self.end - self.start) * progress

    def _on_step(self) -> bool:
        return True
