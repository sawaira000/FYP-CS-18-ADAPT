# ML Documentation

## Hardware budget
GTX 1050 Ti — 4 GB VRAM (≈3.3 GB free with desktop apps), Pascal sm_61, no Tensor Cores, weak FP16.
CPU i5-12400 6C/12T, 15.7 GB RAM.

## 1. LightGBM behavioral classifier (`AI Modules/LightGBM_Module/`)
### M2 (2026-12-16): 5 classes, honest protocol — model card: `docs/model-card-lightgbm.md`
- Run `models/runs/20261216_180813_adapt5/` (not promoted). Scheme `adapt5` (ADR-019).
- Data: 1,170 sessions / 2,782 windows (attack_data 542, evtx_mitre 265, evtx 249, mordor 114).
- Protocol: fixed 20 % session-grouped hold-out (235 sessions) + 5×3 grouped CV on the rest.
- **Held-out test: accuracy 0.553, macro-F1 0.438** (majority baseline 0.474). Targets (0.80 / 0.65) **not met**.

Experiments (dev CV 5×3 unless noted; experiment reports in `models/experiments/`):

| Id | Change | Acc | Macro-F1 | Bal. acc | Majority |
|---|---|---|---|---|---|
| E0 | old setup: adapt4, no hold-out, shortcuts kept | 0.761 | 0.531 | 0.488 | 0.707 |
| E0b | adapt5, shortcuts kept | 0.593 | 0.503 | 0.483 | 0.475 |
| **E1** | **adapt5, collector tokens removed (final)** | **0.587** | **0.495** | **0.476** | 0.475 |
| E2 | + canonical event-type counts | 0.584 | 0.487 | 0.471 | 0.475 |
| E3 | drop windows without activity | 0.571 | 0.454 | 0.438 | 0.483 |
| E4a | class weight sqrt | 0.571 | 0.493 | 0.488 | 0.475 |
| E4b | class weight balanced | 0.544 | 0.483 | 0.501 | 0.475 |
| E4c | per-class decision weights (tuned on OOF) | 0.589 | 0.503 | — | 0.475 |
| E5 | 5 hyper-parameter settings | 0.578–0.589 | 0.473–0.495 | — | 0.475 |
| E6 | session decision by mean probability | 0.569 sess. | (vote 0.571) | — | — |

Findings: E0 reproduces the 2026-12-08 report, so the code is faithful; its 0.76 was mostly the majority class.
Removing the shortcut tokens costs only 0.006, so the model learns behaviour, not dataset identity (errors are
spread over all four datasets: per-dataset accuracy 0.51–0.59). No feature, weighting or hyper-parameter change
helped, so the ceiling comes from the labels (one label per recording) and the missing benign class, not the model.

### Before M2 (trained 2026-12-08, `models/lgbm_adapt.pkl`, still the default)
- Label scheme `adapt4`; 47 features; 2,791 windows / 1,180 sessions; grouped CV 5×3, no hold-out.
- Window acc 0.759 ± 0.033 · balanced acc 0.493 · macro-F1 0.532 · session acc 0.725. AD-attack head acc 0.717.
- Hardware: CPU only; RAM is the constraint (`max_events_per_session: 250000`, 3 workers; rebuild ≈ 4.5 min).

## 2. PPO deception agent (`AI Modules/PPO_Module/`)
- Stable-Baselines3 PPO, MLP policy, CPU. Obs: 12 floats [0,1]; actions: Discrete(6).
- Env: CyberBattleSim, max 60 steps, 4 attacker profiles (random, credential_harvester, data_thief, lateral_mover).
- Runs: `run_20261208_145027` (200k steps, 24 min, random attacker only), `run_20261208_155227` (300k steps, 57 min, 4 profiles). Configs in `models/metadata/`.
- **M3b (2026-12-19):** active run `run_20261219_085600_seed3`, trained on attacker model v2 (memory, goals; ADR-021).
  Beats random, fixed and setup playbook on 4 of 4 profiles; SC-4 met in simulation (up to 56 % of actions differ);
  5–12 points below the attacker-blind `refresh_cycle` script. Previous run (v1): SC-4 not met, 8 %.
  Details, tuning and limits: `docs/model-card-ppo.md`. Acceptance rules: ADR-020.

## 3. LLM generator (planned)
| Model (Ollama, Q4) | Approx. size | Fit on 4 GB |
|---|---|---|
| Llama 3.x 8B Q4_K_M | ~4.7 GB | Partial GPU offload; ~CPU-bound, slow but workable |
| 3B–4B class Q4 | ~2–2.5 GB | Fully on GPU — **recommended default** |
| 1B class Q4 | ~1 GB | Fast fallback |
Final choice after proposal review (proposal mentions Llama 3 8B).
