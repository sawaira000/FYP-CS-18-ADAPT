#!/usr/bin/env bash
# Run ADAPT PPO training in the CyberBattleSim WSL venv.
# Usage: bash scripts/train.sh [--resume RUN_NAME] [--timesteps N]
set -euo pipefail
PYTHON="${ADAPT_PPO_PYTHON:-$HOME/adapt-ppo-venv/bin/python}"  # override with ADAPT_PPO_PYTHON
MODULE_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$MODULE_DIR"
exec "$PYTHON" -m training.train "$@"
