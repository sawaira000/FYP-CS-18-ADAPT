"""ADAPT PPO training pipeline — production quality.

Runs inside the WSL CyberBattleSim venv (Python 3.10).

Usage
-----
# Full training (steps from config/ppo_config.yaml):
    python -m training.train

# Custom timesteps:
    python -m training.train --timesteps 100000

# Resume from a previous run:
    python -m training.train --resume run_20240101_120000

# Another training seed / a config override / output outside the repo (tuning):
    python -m training.train --seed 2 --set training.ent_coef=0.05 --output-root /tmp/tune

The pipeline
------------
1. Load YAML config and reward weights.
2. Build the CyberBattleSim ADAPT environment (14-node scenario).
3. Run the Gymnasium env checker — fail fast if something is wrong.
4. Wrap with SB3 Monitor for per-episode reward CSV.
5. Create PPO with tuned hyperparameters (or restore from checkpoint).
6. Train with periodic checkpointing and episode logging.
7. Save a NEW folder models/runs/<run>/ (model, configs, metadata, SHA-256
   manifest). Existing models are never overwritten. The policy served to the
   backend is chosen separately (models/ACTIVE_RUN).
8. Print a plain-English training summary.
"""

from __future__ import annotations

import argparse
import json
import logging
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path

import yaml
from stable_baselines3.common.callbacks import CheckpointCallback
from stable_baselines3.common.env_checker import check_env
from stable_baselines3.common.monitor import Monitor
from stable_baselines3.common.vec_env import DummyVecEnv, VecNormalize

MODULE_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(MODULE_ROOT))

from agent.ppo_agent import ADAPTPPOAgent  # noqa: E402
from environment.adapt_env import ADAPTDeceptionEnv  # noqa: E402
from environment.reward_function import ADAPTRewardFunction  # noqa: E402

from adapt_core.integrity import write_manifest  # noqa: E402
from training.callbacks import ADAPTTrainingLogger, EntropySchedule  # noqa: E402
from training.checkpoint_manager import CheckpointManager  # noqa: E402

LOGGER = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def load_config(path: Path) -> dict:
    with path.open("r", encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def build_env(config: dict, reward_weights: dict) -> ADAPTDeceptionEnv:
    env_cfg = config["environment"]
    return ADAPTDeceptionEnv(
        max_steps=env_cfg["max_steps"],
        attacker_steps_per_turn=env_cfg["attacker_steps_per_turn"],
        seed=config["project"]["seed"],
        reward_weights=reward_weights,
        attacker_profiles=env_cfg.get("attacker_profiles"),
        attacker_model=env_cfg["attacker_model"],
        lost_interest=env_cfg["lost_interest"],
    )


def apply_overrides(config: dict, items) -> None:
    """Apply `--set section.key=value` overrides; only existing keys are accepted."""
    for item in items:
        key, sep, raw = item.partition("=")
        *parents, leaf = key.split(".")
        node = config
        for part in parents:
            node = node.get(part, {}) if isinstance(node, dict) else {}
        if not sep or not isinstance(node, dict) or leaf not in node:
            raise ValueError(f"unknown config override: {item!r}")
        node[leaf] = yaml.safe_load(raw)


def print_banner(title: str) -> None:
    bar = "=" * 60
    LOGGER.info(bar)
    LOGGER.info("  %s", title)
    LOGGER.info(bar)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main() -> int:
    parser = argparse.ArgumentParser(description="ADAPT PPO training pipeline")
    parser.add_argument(
        "--config", default=str(MODULE_ROOT / "config" / "ppo_config.yaml"),
        help="Path to ppo_config.yaml",
    )
    parser.add_argument(
        "--resume", default=None,
        help="Run name to resume (must have an existing checkpoint)",
    )
    parser.add_argument(
        "--timesteps", type=int, default=None,
        help="Override total_timesteps from config",
    )
    parser.add_argument("--seed", type=int, default=None, help="Override project.seed")
    parser.add_argument("--set", action="append", default=[], metavar="KEY=VALUE",
                        help="Override a config value, e.g. training.ent_coef=0.05")
    parser.add_argument("--run-name", default=None, help="Name of the new run")
    parser.add_argument("--output-root", type=Path, default=MODULE_ROOT,
                        help="Where models/, logs/ and checkpoints/ are written")
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s  %(levelname)-8s  %(name)s: %(message)s",
        datefmt="%H:%M:%S",
    )
    # CyberBattleSim logs every simulated attacker step at INFO; that floods
    # the console and slows training several times. Keep warnings only.
    for noisy in ("cyberbattle", "environment.action_mapper"):
        logging.getLogger(noisy).setLevel(logging.WARNING)

    # 1. Configuration ---------------------------------------------------
    config_path = Path(args.config)
    config = load_config(config_path)
    apply_overrides(config, args.set)
    if args.seed is not None:
        config["project"]["seed"] = args.seed
    training_cfg = config["training"]
    output_root = args.output_root.resolve()
    total_timesteps = args.timesteps or training_cfg["total_timesteps"]
    seed = config["project"]["seed"]

    reward_weights = ADAPTRewardFunction.from_yaml(
        MODULE_ROOT / "config" / "reward_config.yaml"
    ).weights

    run_name = (
        args.resume
        or args.run_name
        or datetime.now(timezone.utc).strftime("run_%Y%m%d_%H%M%S") + f"_seed{seed}"
    )
    run_dir = output_root / "models" / "runs" / run_name
    if run_dir.exists():
        raise FileExistsError(f"{run_dir} already exists; runs are never overwritten")
    print_banner(f"ADAPT PPO Training  —  run: {run_name}")
    LOGGER.info("Total timesteps  : %d", total_timesteps)
    LOGGER.info("Seed             : %d", seed)
    LOGGER.info("Device           : %s", training_cfg["device"])

    # 2. Environment -----------------------------------------------------
    LOGGER.info("Building CyberBattleSim ADAPT environment …")
    n_envs = training_cfg["n_envs"]
    env = build_env(config, reward_weights)

    LOGGER.info("Running Gymnasium environment checker …")
    check_env(env, warn=True)
    LOGGER.info("Environment OK — 14-node scenario, 6 actions, 12-feature obs")

    env.close()

    log_dir = output_root / "logs" / run_name
    log_dir.mkdir(parents=True, exist_ok=True)

    # One process: a simulator step is too cheap for subprocess overhead.
    # SB3 seeds environment i with seed + i, so every one differs.
    vec_env = DummyVecEnv([
        (lambda i=i: Monitor(build_env(config, reward_weights), str(log_dir / f"monitor_{i}.csv")))
        for i in range(n_envs)
    ])
    if training_cfg["normalize_reward"]:
        # Rewards only. Observations stay raw so the policy can be served
        # without extra statistics. Monitor still logs unscaled rewards.
        vec_env = VecNormalize(vec_env, norm_obs=False, norm_reward=True, gamma=training_cfg["gamma"])

    # 3. Agent -----------------------------------------------------------
    checkpoint_manager = CheckpointManager(output_root, run_name)

    agent = ADAPTPPOAgent(
        env=vec_env,
        verbose=0,
        learning_rate=training_cfg["learning_rate"],
        n_steps=training_cfg["n_steps"],
        batch_size=training_cfg["batch_size"],
        n_epochs=training_cfg["n_epochs"],
        gamma=training_cfg["gamma"],
        gae_lambda=training_cfg["gae_lambda"],
        clip_range=training_cfg["clip_range"],
        ent_coef=training_cfg["ent_coef"],
        vf_coef=training_cfg["vf_coef"],
        max_grad_norm=training_cfg["max_grad_norm"],
        device=training_cfg["device"],
        seed=seed,
    )

    if args.resume:
        checkpoint = CheckpointManager.latest_checkpoint(
            output_root / "checkpoints" / args.resume
        )
        if checkpoint is None:
            LOGGER.error("No checkpoint found for run '%s'", args.resume)
            return 1
        LOGGER.info("Resuming from checkpoint: %s", checkpoint)
        checkpoint_manager.restore_checkpoint(agent, checkpoint)

    # 4. Callbacks -------------------------------------------------------
    training_logger = ADAPTTrainingLogger(log_dir / "episodes.csv")
    checkpoint_callback = CheckpointCallback(
        save_freq=max(training_cfg["checkpoint_freq"] // n_envs, 1),
        save_path=str(output_root / "checkpoints" / run_name),
        name_prefix="ppo_adapt",
        verbose=0,
    )

    # 5. Train -----------------------------------------------------------
    LOGGER.info("Starting training …")
    start = datetime.now(timezone.utc)
    agent.train(
        total_timesteps=total_timesteps,
        callbacks=[
            training_logger,
            checkpoint_callback,
            EntropySchedule(training_cfg["ent_coef"], training_cfg["ent_coef_final"], total_timesteps),
        ],
    )
    elapsed = (datetime.now(timezone.utc) - start).total_seconds()

    # 6. Save ------------------------------------------------------------
    run_dir.mkdir(parents=True)
    final_model = run_dir / "adapt_ppo.zip"
    agent.model.save(str(final_model))
    (run_dir / "ppo_config.yaml").write_text(yaml.safe_dump(config, sort_keys=False), encoding="utf-8")
    shutil.copy(MODULE_ROOT / "config" / "reward_config.yaml", run_dir / "reward_config.yaml")

    metadata = {
        "run_name": run_name,
        "saved_at": datetime.now(timezone.utc).isoformat(),
        "total_timesteps": total_timesteps,
        "elapsed_seconds": round(elapsed, 1),
        "final_model": final_model.name,
        "resumed_from": args.resume,
        "config": config,
        "reward_weights": reward_weights,
    }
    meta_path = run_dir / "metadata.json"
    meta_path.write_text(json.dumps(metadata, indent=2), encoding="utf-8")

    write_manifest(run_dir)

    # 7. Summary ---------------------------------------------------------
    print_banner("Training Complete")
    LOGGER.info("Elapsed          : %.0f seconds (%.1f min)", elapsed, elapsed / 60)
    LOGGER.info("Final model      : %s", final_model)
    LOGGER.info("Logs             : %s", log_dir)
    LOGGER.info("Metadata         : %s", meta_path)
    LOGGER.info("")
    LOGGER.info("Next steps:")
    LOGGER.info("  Evaluate  : python -m evaluation.evaluate --run %s", run_dir)
    LOGGER.info("  Predict   : python -m agent.predict --model %s", final_model)

    agent.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
