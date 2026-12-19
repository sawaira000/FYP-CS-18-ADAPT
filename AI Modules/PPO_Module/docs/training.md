# Training the ADAPT PPO Agent

## Hardware requirements

- CPU-only training is fully supported (and the default).
- 8 GB RAM minimum. The CyberBattleSim network model is graph-based; each episode uses ~500 MB.
- Estimated training speed: ~160 steps/sec on a modern laptop CPU.
- 50,000 timesteps (default) ≈ 5 minutes. 200,000 timesteps ≈ 20 minutes.

## Setup

All training runs inside the WSL Ubuntu CyberBattleSim venv:

```bash
# From a WSL Ubuntu terminal:
cd "/mnt/d/ADAPT-FYP-CS-18/FYP-CS-18-ADAPT/AI Modules/PPO_Module"
source ~/adapt-ppo-venv/bin/activate
```

## Smoke run (verify pipeline, 512 timesteps)

```bash
python -m tests.smoke_train
```

Expected output:
```
Building CyberBattleSim-backed ADAPT environment...
Validating environment with the Gymnasium checker...
Environment validation successful.
Running PPO smoke training (512 timesteps)...
...
Smoke training completed successfully.
```

## Full training

```bash
python -m training.train
# or with a custom timestep count:
python -m training.train --timesteps 100000
```

The pipeline:
1. Loads `config/ppo_config.yaml` and `config/reward_config.yaml`.
2. Builds the CyberBattleSim ADAPT environment.
3. Runs the Gymnasium env checker.
4. Wraps the environment with the SB3 Monitor.
5. Trains PPO.
6. Saves a checkpoint every `checkpoint_freq` timesteps (default 20480).
7. Saves a new folder `models/runs/<run>/` with model, configs, metadata and SHA-256 manifest.

Useful options: `--seed 2`, `--set training.ent_coef=0.05`, `--output-root /tmp/tune`, `--run-name NAME`.

## Resuming training

```bash
python -m training.train --resume run_20240101_120000
```

Finds the newest checkpoint in `checkpoints/run_20240101_120000/` and continues.

## Configuration

Edit `config/ppo_config.yaml` to adjust PPO hyperparameters, episode length, attacker steps per turn.  
Edit `config/reward_config.yaml` to adjust reward weights.

## Key hyperparameters (defaults)

| Parameter | Value | Rationale |
|---|---|---|
| learning_rate | 6e-4 | Found in M3 tuning |
| n_envs × n_steps | 8 × 256 | Steps per rollout |
| batch_size | 128 | Minibatch for gradient update |
| n_epochs | 10 | Updates per rollout |
| gamma | 0.9 | 0.95–0.99 were worse on attacker model v2 |
| ent_coef | 0.01 | Encourage exploration across 6 actions |
| clip_range | 0.2 | Standard PPO clipping |
