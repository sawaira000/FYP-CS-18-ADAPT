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

## ADR-015 — Public datasets only; no self-made datasets
- **Date:** 2026-12-10 · **Status:** Accepted (user decision)
- **Context:** proposal SC-3 mentions a "controlled attacker-session dataset"; the team will not create datasets.
- **Decision:** all training and testing use public datasets (Mordor/OTRF, EVTX-ATTACK-SAMPLES, Splunk attack_data,
  EVTX-to-MITRE, CyberBattleSim). SC-3 (≥80 %) is measured on a held-out, session-grouped public test split.
  Attacks run in the deception network are for demonstration and the static-baseline comparison only.
- **Consequences:** no lab dataset recording or retraining on lab data (removed from M10). SC-3 wording to be
  confirmed with the supervisor. Domain shift between public Windows logs and live lab logs is handled by the
  canonical event format (M1) and documented honestly.

## ADR-016 — Four main components, 12 modules, deception network kept
- **Date:** 2026-12-10 · **Status:** Accepted (user decision)
- **Decision:** the project is organised as four components — (1) AI modules, (2) seeding scripts, (3) Deception
  VLAN (the lab / deception network), (4) dashboard — delivered through the existing 12 modules M0–M11
  (mapping in `module-plan.md`). The deception network stays fully in scope.
- **Final package:** one-command install & run (Docker Compose + setup script), delivered in M11.
