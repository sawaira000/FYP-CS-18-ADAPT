# ML Plan & Hardware Fit

Hardware: GTX 1050 Ti 4 GB (Pascal, sm_61, no Tensor Cores; ≈3.3 GB free with desktop apps), i5-12400 6C/12T,
15.7 GB RAM, ample disk. Current results in `ml-documentation.md`.

## 1. Model compatibility
| Model | Where | Memory | Feasible? | Notes |
|---|---|---|---|---|
| LightGBM (≈5.7 MB model) | CPU | Training: 2–6 GB RAM (dataset dependent); inference < 100 MB | ✅ | GPU LightGBM not worth it on Pascal/Windows |
| PPO MLP policy (SB3) | CPU | < 500 MB RAM | ✅ | 300k steps ≈ 57 min previously; GPU gives no gain for small MLPs |
| CyberBattleSim | CPU, WSL | ~1 GB | ✅ | Training env only |
| Llama 3 8B Q4_K_M | Ollama, GPU + CPU | ≈4.9 GB weights + KV cache → ~3 GB GPU + ~2.5 GB RAM | ⚠ works, partially offloaded | Estimated a few tokens/s; acceptable for async generation |
| Llama 3.2 3B Q4 | Ollama, GPU | ≈2.0–2.5 GB VRAM | ✅ fully on GPU | Fallback; much faster |
| 1B-class Q4 | GPU/CPU | ≈1 GB | ✅ | Emergency fallback / tests |
Speeds above are estimates; M4 will measure real tokens/s before choosing defaults.

## 2. Training feasibility
- **No GPU training is planned.** LightGBM and PPO train on CPU; LLM is used prompt-only (proposal §6.1).
- LightGBM full training: ≈15–30 min CPU, limit workers to 3 to stay within RAM.
- PPO retraining (only if M3 evaluation fails): ≈1 h per 300k steps on CPU in WSL.
- Every training run needs approval; outputs go to new versioned files (no overwrite).

## 3. CPU alternatives / fallbacks
- LLM: if GPU unavailable, Ollama runs on CPU (8B very slow → use 3B/1B); pre-generate a content pool before demos.
- All inference paths (LightGBM, PPO) are CPU-only by design.

## 4. Optimization
- LLM: `num_ctx` 2048, `num_gpu` layers tuned to VRAM, keep model loaded only during generation phases
  (`keep_alive`), concurrency 1, response caching, JSON mode.
- Mixed precision: not useful on Pascal (weak FP16); quantization (Q4) is the effective optimization.
- LightGBM: feature pruning by gain, `num_threads=6`, early stopping.
- RAM budget when everything runs (target ≤ 13 GB):

| Component | RAM |
|---|---|
| Windows + browser + VS Code | ~4.5 GB |
| WSL2 + Docker: Samba AD, 4 decoys, attacker | ~2.5 GB |
| Loki + Alloy (+ Grafana optional) | ~0.7 GB |
| Backend + LightGBM + PPO | ~0.8 GB |
| Ollama 8B (RAM part) | ~2.5 GB (3B: ~0.5 GB) |
| Dashboard dev server | ~0.5 GB |
| **Total** | **≈11.5 GB** (Windows Server VM instead of Samba would add ≈3–4 GB → over budget) |

## 5. Per-model plan
### LightGBM (M2, M10)
Fix taxonomy (D-08) → canonical-event features → class weighting / balanced sampling → grouped CV → threshold/
calibration → risk score = f(phase severity, confidence, honeytoken hit, activity rate) → model card. Public datasets
only: SC-3 (≥80 %) is measured on a held-out, session-grouped public test split. In M10 the model only *runs* on live
deception-network logs for demonstration.
### PPO (M3)
Reproduce evaluation → verify observation semantics → adapter → demonstrate behaviour-dependent actions (SC-4).
Retraining with a revised reward only if evaluation fails.
### LLM (M4)
Prompt templates + JSON schemas per artefact; relevance rubric; latency measurement on 8B vs 3B; pick defaults.

## 6. Experiment tracking
Each run: config snapshot, seed, data version (hash of file list), metrics JSON, model SHA-256, stored under
`<module>/models/<run_id>/`. Results summarized in `ml-documentation.md`.
