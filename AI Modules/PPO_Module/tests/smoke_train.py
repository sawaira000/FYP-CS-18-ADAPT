"""Simulator-backed smoke training run.

Verifies the complete pipeline (environment -> PPO -> checkpoint -> reload
-> prediction) with a very short training budget. Run from PPO_Module:

    python -m tests.smoke_train
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from stable_baselines3.common.monitor import Monitor

from agent.ppo_agent import ADAPTPPOAgent
from environment.adapt_env import ADAPTDeceptionEnv
from training.checkpoint_manager import CheckpointManager

SMOKE_TIMESTEPS = 512


def main() -> int:
    print("Building CyberBattleSim-backed ADAPT environment...")
    env = ADAPTDeceptionEnv(
        max_steps=8, attacker_steps_per_turn=2, seed=42
    )

    print("Validating environment with the Gymnasium checker...")
    agent = ADAPTPPOAgent(
        env=Monitor(env), n_steps=64, batch_size=64, n_epochs=4, seed=42
    )
    agent.validate_environment()
    print("Environment validation successful.")

    print(f"Running PPO smoke training ({SMOKE_TIMESTEPS} timesteps)...")
    agent.train(total_timesteps=SMOKE_TIMESTEPS)

    manager = CheckpointManager(Path("."), "smoke")
    checkpoint = manager.save_checkpoint(agent.model, SMOKE_TIMESTEPS)
    final = manager.save_final(agent.model, "smoke")
    print(f"Checkpoint: {checkpoint}")
    print(f"Final model: {final}")

    print("Reloading model and predicting...")
    agent.load(str(final))
    observation, _ = env.reset(seed=42)
    action, probability = agent.predict(observation)
    print(f"Predicted action {action} (p={probability:.3f})")

    agent.close()
    print("Smoke training completed successfully.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
