# Setup

> Nothing has been installed yet. Steps below are the **proposed** setup and require approval before execution.

## Current machine (verified 2026-12-09)
Windows 11 Enterprise 26200 · i5-12400 (6C/12T) · 15.7 GB RAM · GTX 1050 Ti 4 GB (driver 560.94, CUDA 12.6 runtime)
· Python 3.15.2 (no packages) · Node 26.14 / npm 11.21 · Git 2.56 · VS Code 1.149 · no WSL / Docker / Ollama / gh.
Full details: `docs/environment-report.md`.

## Proposed setup (pending approval)
1. **Python for LightGBM + backend:** install Python 3.11 (or 3.10) next to 3.15; create `.venv` in repo root;
   install `lightgbm scikit-learn pandas numpy joblib pyyaml pytest`.
2. **PPO / CyberBattleSim:** install WSL2 + Ubuntu, Python 3.10 venv, CyberBattleSim (editable), then
   `AI Modules/PPO_Module/requirements.txt`. For **inference only** (backend), SB3 + CPU torch in the Windows venv is enough.
3. **LLM:** install Ollama for Windows; pull a quantized model sized for 4 GB VRAM (see `ml-documentation.md`).
4. **Dashboard:** Node already installed; `npm create vite@latest` (React + TS) when phase starts.
5. **Datasets:** place under git-ignored `data/raw/`; configure paths in YAML, not code.

## Running existing code (once set up)
- LightGBM: `cd "AI Modules/LightGBM_Module"; python train.py --max_mordor 5` (smoke), `python predict.py --test`.
- PPO: in WSL, `python -m pytest tests` and `python -m training.train --timesteps 200000` (needs approval).
