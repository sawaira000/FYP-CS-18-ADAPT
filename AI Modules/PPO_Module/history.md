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

### 2026-12-19 14:30 — M3b: smarter simulated attackers, PPO agent retrained (Claude)
- **Result:** new active agent `run_20261219_085600_seed3`. SC-4 **met in the simulator**: up to 56 % of actions differ
  (10 % needed), 500 episodes per attacker on unused seeds. Beats random, fixed and setup playbook on 4 of 4 attackers.
- **Weakness:** the new attacker-blind script `refresh_cycle` scores 5–12 points higher on every attacker (KI-19).
- **Created:** `environment/attacker_memory.py`, `evaluation/attacker_check.py`, `tests/test_attacker_memory.py`, 3 runs in
  `models/runs/`, 7 reports in `models/experiments/`, ADR-021. **Deleted:** nothing; all older agents kept.
- **Modified:** PPO adapter, action mapper, environment, training, evaluation, baselines, config; `models/ACTIVE_RUN`; docs.
- **Checked:** attacker model v1 gives exactly the old scores; pre-training limits passed; robust to lost interest 0.05–0.5.
- **Tests:** PPO 70/70 (WSL); LightGBM 20/20; core 237 (Windows), 236 (WSL). **Dependencies:** none added.
- **Pending:** commit (needs approval); lab evidence (M10); M2 run promotion.

### 2026-12-19 — M3b: simulator improvement plan drafted (Claude)
- User reports the supervisor agreed to improve the simulated attackers and retrain, if the change is sound.
- **Created:** `docs/m3b-plan.md` (draft, awaiting approval). **Modified:** history files. **Deleted:** nothing.
- **Found (code reading):** attackers have no memory and old decoys keep earning full reward, so waiting is enough.
- No code, config or model changed; no tests or training run. **Pending:** approval of the plan and the training.

### 2026-12-19 12:58 — M3: PPO agent retrained, tested and connected (Claude)
- **Result:** active agent `run_20261219_072959_seed1` beats the random and fixed baselines on 4 of 4 attackers; decision
  0.5 ms. **SC-4 not met:** at most 8 % of actions differ (10 % needed). Level with the static setup playbook.
- **Created:** PPO `evaluation/statistics.py`, `environment/live_observation.py`, `agent/numpy_policy.py`, `agent/export.py`,
  3 test files, `models/runs/` (3 runs), `models/experiments/` (5 reports), `models/ACTIVE_RUN`; LightGBM
  `tests/test_bridge.py`; `docs/model-card-ppo.md`; ADR-020.
- **Modified:** PPO training, evaluation, config, environment seeding, policy; LightGBM `bridge.py` (needs `session_id`);
  core cross-check test; docs. **Deleted:** nothing. The 2026-12-08 agents are kept.
- **Fixed:** training was not reproducible; `--resume` found no checkpoint; bridge picked the model by file date.
- **Tests:** PPO 58/58 (WSL); LightGBM 20/20; core 237 passed (Windows), 236 passed (WSL).
- **Dependencies:** none added.
- **Pending:** decision on SC-4; commit (needs approval); M2 run promotion; adapter check on real decoy logs (M7/M10).

### 2026-12-19 — M3 started: previous PPO work checked, plan drafted (Claude)
- **Created:** `docs/m3-plan.md` (draft, awaiting approval). **Deleted:** nothing. No code, config or model changed.
- **Modified:** `docs/models-accuracy-report.md` and its online copy, `docs/ml-documentation.md`: run 145027 was 200k
  steps on the random attacker only, not 300k on 4 profiles (error in the 2026-12-16 report); history files.
- **Verified:** PPO tests 33/33; decision p95 about 0.5 ms; 2,000 evaluation episodes (2 agents, 3 baselines).
- **Result:** no single agent passes M3. Agent 145027 beats both baselines but does not adapt; agent 155227 adapts but
  does not clearly beat the fixed baseline. Live observation differs in meaning from the simulator's.
- **Pending:** approval of the plan, the training runs and the Windows inference route.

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
