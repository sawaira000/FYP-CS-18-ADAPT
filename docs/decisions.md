# Architecture Decision Records

Format: `ADR-NNN — Title` · Date · Status (Proposed / Accepted / Superseded) · Context · Decision · Consequences.

## ADR-001 — Documentation and history system
- **Date:** 2026-12-09 · **Status:** Accepted
- **Context:** Two-person team plus AI assistant across many sessions; need continuity.
- **Decision:** `CLAUDE.md` (rules), root `history.md`, per-directory `history.md`, and `docs/` set.
- **Consequences:** Every change must update the relevant history files.

## ADR-002 — CPU for LightGBM and PPO; GPU reserved for LLM inference
- **Date:** 2026-12-09 · **Status:** Proposed (pending proposal review)
- **Context:** GPU is GTX 1050 Ti (4 GB, Pascal). LightGBM on tabular data and PPO with small MLP policies are
  CPU-efficient; existing configs already use `device: cpu`.
- **Decision:** Keep LightGBM/PPO on CPU (i5-12400, 12 threads). Use the GPU only for quantized LLM inference.
- **Consequences:** No CUDA toolkit needed for training; only the NVIDIA driver (present, CUDA 12.6 runtime).

## ADR-003 … ADR-014 — Plan decisions D-01 … D-12
- **Date:** 2026-12-09 · **Status:** Proposed — awaiting user approval
- Listed with recommendations and alternatives in `development-roadmap.md` §3 (module order, Python runtimes,
  AD implementation, container runtime, database, logging stack, LLM model, label taxonomy, no online RL,
  demo mode, recommended additions, dashboard stack). Each becomes an accepted ADR here once approved.
