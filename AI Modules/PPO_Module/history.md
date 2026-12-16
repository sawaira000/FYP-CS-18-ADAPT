# history.md — PPO_Module/

## Baseline state (inspected 2026-12-09, no changes made)
- Code: `environment/` (Gymnasium env, CyberBattleSim adapter, reward, action mapper), `agent/` (SB3 PPO wrapper,
  `policy.py` for inference), `training/`, `evaluation/`, `tests/` (README claims 27 passing — not re-verified here).
- Trained models (tracked): `models/adapt_ppo_run_20261208_145027.zip`, `models/adapt_ppo_run_20261208_155227.zip`
  (300k timesteps), configs in `models/metadata/`.
- Runtime target: WSL Ubuntu, Python 3.10 venv at `/home/Khan/CyberBattleSim/.venv` — **WSL not installed on this PC** (KI-02).
- Hardcoded paths in `scripts/*.sh` (KI-05); `train_full_out.txt` 18.8 MB log tracked (KI-07); empty `notepad` file (KI-08).

## Pending
- [ ] Set up WSL + CyberBattleSim, run tests, re-run evaluation vs. baselines (after approval).

## Log
### 2026-12-16 — M1: adapt_core available (Claude)
- Modified `scripts/setup.sh`: installs the shared `adapt_core` package (editable, from repo root) and checks the
  import. Re-run in WSL: OK. pydantic 2.14.4 + adapt-core 0.1.0 installed in `~/adapt-ppo-venv`.
- No PPO code changed. Tests 33/33 passed. `tests/core/test_core_crosscheck.py` confirms `environment/actions.py`
  and `observation_builder.py` match `adapt_core`, and that real `ADAPTPolicy.decide()` output converts to
  `DeceptionDecision`.

### 2026-12-10 — M0 baseline (Claude)
WSL Ubuntu-22.04 `~/adapt-ppo-venv` (Python 3.10.12, torch 2.14.1+cpu, gymnasium 0.29.1, SB3 2.3.2, CyberBattleSim
editable). Tests: **33/33 passed** (3.4 s). `scripts/setup.sh`, `train.sh`, `evaluate.sh` now use `ADAPT_PPO_VENV` /
`ADAPT_PPO_PYTHON` / `CBS_DIR` (no `/home/Khan` paths); README, `docs/training.md`, `requirements.txt` updated.
No training run (that is M3).

### 2026-12-09 15:10 — Created this file (Claude). No code changes.
