"""Checkpoint management for ADAPT PPO training.

Rules:
- periodic checkpoints: checkpoints/ppo_<run>/checkpoint_<step>.zip
- final model: models/adapt_ppo_<run>.zip
- never silently overwrite: a target that already exists is versioned
  with a numeric suffix instead of being replaced.
"""

from __future__ import annotations

import json
import logging
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

LOGGER = logging.getLogger(__name__)


class CheckpointManager:
    """Save checkpoints and training metadata with versioning."""

    def __init__(self, root: Path, run_name: str):
        self.root = Path(root)
        self.run_name = run_name
        self.checkpoint_dir = self.root / "checkpoints" / run_name
        self.model_dir = self.root / "models"
        self.metadata_dir = self.root / "models" / "metadata"
        self.checkpoint_dir.mkdir(parents=True, exist_ok=True)
        self.model_dir.mkdir(parents=True, exist_ok=True)
        self.metadata_dir.mkdir(parents=True, exist_ok=True)

    # ------------------------------------------------------------------

    def unique_path(self, path: Path) -> Path:
        """Return a non-existing path (append _1, _2, ... if needed)."""
        if not path.exists():
            return path
        stem, suffix = path.stem, path.suffix
        counter = 1
        while True:
            candidate = path.with_name(f"{stem}_{counter}{suffix}")
            if not candidate.exists():
                return candidate
            counter += 1

    def save_checkpoint(self, model, timestep: int) -> Path:
        target = self.unique_path(
            self.checkpoint_dir / f"checkpoint_{timestep}.zip"
        )
        model.save(str(target))
        LOGGER.info("Checkpoint saved: %s", target)
        return target

    def save_final(self, model, name: str = "adapt_ppo") -> Path:
        target = self.unique_path(self.model_dir / f"{name}_{self.run_name}.zip")
        model.save(str(target))
        LOGGER.info("Final model saved: %s", target)
        return target

    def save_metadata(self, config: dict, extra: Optional[dict] = None) -> Path:
        metadata = {
            "run_name": self.run_name,
            "saved_at": datetime.now(timezone.utc).isoformat(),
            "config": config,
        }
        if extra:
            metadata.update(extra)
        target = self.unique_path(
            self.metadata_dir / f"{self.run_name}_metadata.json"
        )
        target.write_text(json.dumps(metadata, indent=2), encoding="utf-8")
        return target

    @staticmethod
    def latest_checkpoint(checkpoint_dir) -> Optional[Path]:
        """Newest checkpoint zip in a directory, if any."""
        directory = Path(checkpoint_dir)
        if not directory.exists():
            return None
        # "checkpoint_<step>" (this class) and "ppo_adapt_<step>_steps"
        # (SB3 CheckpointCallback, used by training/train.py)
        found = [(re.search(r"_(\d+)(?:_steps)?$", p.stem), p) for p in directory.glob("*.zip")]
        candidates = [p for _, p in sorted((int(m.group(1)), p) for m, p in found if m)]
        return candidates[-1] if candidates else None

    def restore_checkpoint(self, agent, checkpoint: Path) -> None:
        """Load model weights from a checkpoint into an agent."""
        agent.model.set_parameters(str(checkpoint))
        LOGGER.info("Restored checkpoint: %s", checkpoint)
