#!/usr/bin/env bash
# Run ADAPT PPO evaluation in the CyberBattleSim WSL venv.
# Usage: bash scripts/evaluate.sh [--model models/<model>.zip] [--episodes N]
set -euo pipefail
PYTHON="/home/Khan/CyberBattleSim/.venv/bin/python"
MODULE_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$MODULE_DIR"
exec "$PYTHON" -m evaluation.evaluate "$@"
