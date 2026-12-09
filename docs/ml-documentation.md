# ML Documentation

## Hardware budget
GTX 1050 Ti — 4 GB VRAM (≈3.3 GB free with desktop apps), Pascal sm_61, no Tensor Cores, weak FP16.
CPU i5-12400 6C/12T, 15.7 GB RAM.

## 1. LightGBM behavioral classifier (`AI Modules/LightGBM_Module/`)
- Trained 2026-12-08 (`models/training_report.json`), label scheme `adapt4`:
  `discovery, credential_access, lateral_movement, post_exploitation`.
- 47 model features; 60 s windows, ≥3 events per window; 2,791 windows / 1,180 sessions.
- Sources: attack_data 542, evtx_mitre 277, evtx 249, mordor 112 sessions.
- Validation: StratifiedGroupKFold by session, 5 folds × 3 repeats.
- **Results:** window acc 0.759 ± 0.033 · balanced acc 0.493 · macro-F1 0.532 · session acc 0.725.
  Target ≥0.80 **not met**. Auxiliary AD-attack model: acc 0.717 (majority baseline 0.669).
- Hardware: CPU only; RAM is the constraint (`max_events_per_session: 250000`, 3 workers).

## 2. PPO deception agent (`AI Modules/PPO_Module/`)
- Stable-Baselines3 PPO, MLP policy, CPU. Obs: 12 floats [0,1]; actions: Discrete(6).
- Env: CyberBattleSim, max 60 steps, 4 attacker profiles (random, credential_harvester, data_thief, lateral_mover).
- Runs: `run_20261208_145027`, `run_20261208_155227` (300k timesteps, ~57 min). Configs in `models/metadata/`.
- Evaluation vs. random/fixed baselines: `evaluation/evaluate.py` (not yet re-run on this PC).

## 3. LLM generator (planned)
| Model (Ollama, Q4) | Approx. size | Fit on 4 GB |
|---|---|---|
| Llama 3.x 8B Q4_K_M | ~4.7 GB | Partial GPU offload; ~CPU-bound, slow but workable |
| 3B–4B class Q4 | ~2–2.5 GB | Fully on GPU — **recommended default** |
| 1B class Q4 | ~1 GB | Fast fallback |
Final choice after proposal review (proposal mentions Llama 3 8B).
