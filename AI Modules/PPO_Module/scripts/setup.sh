#!/usr/bin/env bash
# ADAPT PPO Module – environment setup (WSL Ubuntu 22.04, Python 3.10).
# Prerequisite (once): sudo apt install -y python3-venv python3-pip python3-dev build-essential
# Run from anywhere; paths are derived from this script's location.
# Overrides: ADAPT_PPO_VENV (default ~/adapt-ppo-venv), CBS_DIR (default <repo>/Datasets/CyberBattleSim-main)

set -euo pipefail

MODULE_DIR="$(cd "$(dirname "$0")/.." && pwd)"
REPO_ROOT="$(cd "$MODULE_DIR/../.." && pwd)"
VENV="${ADAPT_PPO_VENV:-$HOME/adapt-ppo-venv}"
CBS_DIR="${CBS_DIR:-$REPO_ROOT/Datasets/CyberBattleSim-main}"
LOCK="$REPO_ROOT/requirements/lock-wsl-ppo.txt"

echo "=== ADAPT PPO Module Setup ==="
echo "venv                : $VENV"
echo "CyberBattleSim root : $CBS_DIR"
echo "PPO_Module root     : $MODULE_DIR"

if [ ! -f "$CBS_DIR/setup.py" ]; then
  echo "ERROR: CyberBattleSim source not found at $CBS_DIR (see docs/datasets.md)"; exit 1
fi

[ -x "$VENV/bin/python" ] || python3 -m venv "$VENV"
PY="$VENV/bin/python"

# CPU-only PyTorch (PPO MLP policy runs on CPU by design)
"$PY" -m pip install --quiet torch --index-url https://download.pytorch.org/whl/cpu
"$PY" -m pip install --quiet --editable "$CBS_DIR"
if [ -f "$LOCK" ]; then
  grep -v '^torch==' "$LOCK" | "$PY" -m pip install --quiet -r /dev/stdin
else
  "$PY" -m pip install --quiet -r "$MODULE_DIR/requirements.txt"
fi
# Shared data contracts (Module M1), installed from the repo root
"$PY" -m pip install --quiet --editable "$REPO_ROOT"

"$PY" -c "import cyberbattle, stable_baselines3, adapt_core; print('cyberbattle + SB3 + adapt_core OK')"
echo "=== Setup complete ==="
echo "Activate     : source $VENV/bin/activate"
echo "Run tests    : python -m pytest tests"
echo "Smoke train  : python -m tests.smoke_train"
echo "Full train   : bash scripts/train.sh"
echo "Evaluate     : bash scripts/evaluate.sh --model models/<model>.zip"
