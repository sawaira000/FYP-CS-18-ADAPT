"""Smoke tests: short simulator-backed training and checkpointing."""

import pytest
from stable_baselines3.common.monitor import Monitor

from agent.ppo_agent import ADAPTPPOAgent
from environment.adapt_env import ADAPTDeceptionEnv
from training.checkpoint_manager import CheckpointManager


@pytest.fixture(scope="module")
def smoke_setup(tmp_path_factory):
    env = ADAPTDeceptionEnv(
        max_steps=4, attacker_steps_per_turn=1, seed=42
    )
    monitored = Monitor(env)
    agent = ADAPTPPOAgent(
        env=monitored, n_steps=16, batch_size=16, n_epochs=2, seed=42
    )
    yield agent
    agent.close()


def test_smoke_training(smoke_setup):
    smoke_setup.train(total_timesteps=32)
    # training must have produced rollouts without crashing
    assert smoke_setup.model.num_timesteps >= 32


def test_checkpoint_manager(tmp_path, smoke_setup):
    manager = CheckpointManager(tmp_path, "test_run")
    path = manager.save_checkpoint(smoke_setup.model, 32)
    assert path.exists()

    final = manager.save_final(smoke_setup.model, "adapt_ppo")
    assert final.exists()

    metadata = manager.save_metadata({"seed": 42})
    assert metadata.exists()

    latest = CheckpointManager.latest_checkpoint(
        tmp_path / "checkpoints" / "test_run"
    )
    assert latest is not None and latest.exists()


def test_no_silent_overwrite(tmp_path, smoke_setup):
    manager = CheckpointManager(tmp_path, "overwrite_run")
    first = manager.save_final(smoke_setup.model, "adapt_ppo")
    second = manager.save_final(smoke_setup.model, "adapt_ppo")
    assert first != second
    assert first.exists() and second.exists()


def test_resume_finds_sb3_checkpoints(tmp_path):
    """train.py writes SB3's names; --resume used to look for another pattern."""
    for name in ("ppo_adapt_20480_steps.zip", "ppo_adapt_102400_steps.zip", "ppo_adapt_40960_steps.zip"):
        (tmp_path / name).touch()
    assert CheckpointManager.latest_checkpoint(tmp_path).name == "ppo_adapt_102400_steps.zip"


def test_config_overrides():
    from training.train import apply_overrides

    config = {"training": {"gamma": 0.9}}
    apply_overrides(config, ["training.gamma=0.95"])
    assert config["training"]["gamma"] == 0.95
    for bad in ("training.gama=1", "training.gamma", "x.y=1"):
        with pytest.raises(ValueError):
            apply_overrides(config, [bad])
