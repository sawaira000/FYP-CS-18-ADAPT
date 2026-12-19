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
- [x] Set up env, run `tests/`, reproduce report (M0/M2).
- [ ] Promote run `20261216_180813_adapt5` (needs user approval).
- [ ] Accuracy target not met: needs better labels / benign class (lab logs, M6/M7).

## Log

### 2026-12-19 12:58 — M3: bridge reworked (Claude)
`bridge.py` now feeds PPO from canonical events with per-session totals (`session_id`, `end_session()`), uses the agent
named in `PPO_Module/models/ACTIVE_RUN` through NumPy, and runs on Windows without torch. New `tests/test_bridge.py`.
Tests 20/20. No model changed. Details: root `history.md`, ADR-020.

### 2026-12-16 18:15 — M2: adapt5, hold-out protocol, versioned runs (Claude)
Window cache rebuilt (1,170 sessions / 2,782 windows, 268 s, 3 workers). Experiments E0–E5 in `models/experiments/`;
final run `models/runs/20261216_180813_adapt5/` (held-out acc 0.553, macro-F1 0.438; targets not met).
EVTX-to-MITRE now read with python-evtx (265 sessions; before, the missing `evtx` lib would have silently dropped them).
Shortcut tokens (`splunk-winevtlog.exe` etc.) excluded via `vocabulary.exclude_patterns`. Predictor verifies
SHA-256 before unpickling; `predict_canonical` returns `adapt_core.Classification`. Not promoted (needs approval).
Tests 16/16. Details: root `history.md`, `docs/model-card-lightgbm.md`.

### 2026-12-10 — M0 baseline (Claude)
Windows `.venv` (Python 3.11.9, lightgbm 4.7.0, scikit-learn 1.9.1, pandas 3.1.2; pins in `requirements/`).
Tests: **11/11 passed**. Needed VC++ 2015–2022 Redistributable (`vcomp140.dll`). Mordor added; all four dataset
paths resolve. `train.py`: docstring example path only. Model not retrained (that is M2).

### 2026-12-09 15:10 — Created this file (Claude). No code changes.
