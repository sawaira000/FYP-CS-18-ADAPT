#!/usr/bin/env bash
# ADAPT PPO Module – environment setup (Ubuntu WSL)
#
# Prerequisites: WSL Ubuntu, uv installed at ~/.local/bin/uv
# Run once from PPO_Module directory.

set -euo pipefail

VENV_PYTHON="/home/Khan/CyberBattleSim/.venv/bin/python"
CBS_DIR="/home/Khan/CyberBattleSim"
MODULE_DIR="$(cd "$(dirname "$0")/.." && pwd)"

echo "=== ADAPT PPO Module Setup ==="
echo "CyberBattleSim root : $CBS_DIR"
echo "PPO_Module root     : $MODULE_DIR"

# Verify the venv exists
if [ ! -f "$VENV_PYTHON" ]; then
  echo "ERROR: CyberBattleSim venv not found at $VENV_PYTHON"
  echo "       Run the CyberBattleSim setup first (see /home/Khan/CyberBattleSim/init.sh)"
  exit 1
fi

# Verify CyberBattleSim is importable
"$VENV_PYTHON" -c "import cyberbattle" 2>/dev/null || {
  echo "Installing CyberBattleSim (editable) into the venv..."
  "$CBS_DIR/.venv/bin/pip" install --editable "$CBS_DIR"
}

# Install ADAPT-specific additions
"$VENV_PYTHON" -m pip install --quiet stable-baselines3==2.3.2 pytest pandas matplotlib

echo "=== Setup complete ==="
echo "Run tests    : python -m pytest tests"
echo "Smoke train  : python -m tests.smoke_train"
echo "Full train   : python -m training.train"
echo "Evaluate     : python -m evaluation.evaluate --model models/<model>.zip"
