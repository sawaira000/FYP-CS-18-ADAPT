# history.md — LightGBM_Module/

## Baseline state (inspected 2026-12-09, no changes made)
- Code: `unified_data_loader.py`, `feature_engineering.py`, `train.py`, `predict.py`, `evaluate.py`, `bridge.py`,
  `ad_attacks.py`, `data_loader.py`, `config/lgbm_config.yaml`, tests in `tests/`.
- Artefacts (tracked in git): `models/lgbm_adapt.pkl` (5.7 MB), `scaler.pkl`, `label_encoder.pkl`,
  `training_report.json` (trained 2026-12-08).
- Metrics: CV window acc 0.759, balanced acc 0.493 → below 80 % target (KI-03).
- `__pycache__/*.pyc` (cpython-313) are tracked despite `.gitignore` (KI-07).
- Datasets not present on this PC (KI-06); no Python packages installed (KI-01). Tests not run.

## Pending
- [ ] Set up env, run `tests/`, reproduce report, improve accuracy (after roadmap approval).

## Log
### 2026-12-10 — M0 baseline (Claude)
Windows `.venv` (Python 3.11.9, lightgbm 4.7.0, scikit-learn 1.9.1, pandas 3.1.2; pins in `requirements/`).
Tests: **11/11 passed**. Needed VC++ 2015–2022 Redistributable (`vcomp140.dll`). Mordor added; all four dataset
paths resolve. `train.py`: docstring example path only. Model not retrained (that is M2).

### 2026-12-09 15:10 — Created this file (Claude). No code changes.
