#!/usr/bin/env bash
# Run ADAPT PPO evaluation in the CyberBattleSim WSL venv.
# Usage: bash scripts/evaluate.sh [--model models/<model>.zip] [--episodes N]
set -euo pipefail
PYTHON="${ADAPT_PPO_PYTHON:-$HOME/adapt-ppo-venv/bin/python}"  # override with ADAPT_PPO_PYTHON
MODULE_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$MODULE_DIR"
exec "$PYTHON" -m evaluation.evaluate "$@"
