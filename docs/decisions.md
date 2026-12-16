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

## ADR-017 — Dataset location: `Datasets/` for raw data, `data/` for processed files
- **Date:** 2026-12-16 · **Status:** Accepted (completes M0)
- **Context:** the M0 plan said "download datasets to `data/raw`", but the datasets were already organised in
  `Datasets/` and the code (`LightGBM_Module/train.py`, PPO `scripts/setup.sh`) reads them from there.
- **Decision:** `Datasets/` (git-ignored) is the official raw public-dataset location. `data/` (git-ignored) is
  reserved for processed/intermediate files (feature caches, local database) and is created on demand. Both are
  configurable via `ADAPT_DATASETS_DIR` / `ADAPT_DATA_DIR` in `.env.example`.
- **Consequences:** no 22 GB move and no code change; plan documents updated to say `Datasets/`.

## ADR-018 — Shared data contracts in `adapt_core` (Module M1)
- **Date:** 2026-12-16 · **Status:** Accepted (formats reviewed and approved by the user)
- **Decision:** one installable package `adapt_core` (Pydantic 2.14 + PyYAML only) defines the 7 contracts,
  the canonical event vocabulary and log mapping, config loader, logging and model-integrity checks
  (`docs/data-contracts.md`). Installed editable (`pip install -e .`) into both the Windows and the WSL environment.
- **Details:** unknown fields rejected; timestamps must be timezone-aware (stored UTC); records are immutable;
  `Classification` / `DeceptionDecision` mirror today's LightGBM / PPO outputs (with `from_lightgbm` /
  `from_policy` converters); fake domains and credentials must use a reserved lab suffix; honeytoken flagging
  keeps the original event type. Phase list = adapt4 + reserved `benign`/`unknown`; risk thresholds 0.3 / 0.6.
- **Consequences:** modules depend on `adapt_core`, never on each other's internals. A format change bumps
  `schema_version`. Tests cross-check the action list and observation order against the PPO module.

## ADR-019 — LightGBM: five classes (adapt5) and an honest evaluation protocol (Module M2, D-08)
- **Date:** 2026-12-16 · **Status:** Accepted (user chose 5 classes and approved the M2 plan)
- **Decision:** the classifier predicts `discovery`, `credential_access`, `lateral_movement`,
  `privilege_escalation` (privilege escalation + persistence) and `post_exploitation` (execution / C2,
  defense evasion, collection / impact). Persistence got its own source label (8) so the old schemes
  (`adapt4`, `attack6`) are unchanged. `adapt_core.AttackPhase` gained `privilege_escalation`;
  `schema_version` is now `1.1` (1.0 records still validate).
- **Protocol:** a fixed, stratified, session-grouped 20 % hold-out test (seed 2026) is used once per final run;
  all tuning uses repeated grouped CV on the other 80 %. Log-collector / harness names (splunk, sysmon,
  winlogbeat, atomic ...) are excluded from the process vocabulary because they identify the dataset, not the
  attacker. Every run writes a new `models/runs/<run_id>/` with config snapshot, hold-out list and SHA-256
  manifest; the predictor verifies the hash before unpickling. Promoting a run (`models/ACTIVE_RUN`) needs user approval.
- **Consequences:** numbers are not directly comparable with the 2026-12-08 report (different classes and
  protocol); E0 reproduces the old setup for the comparison. The PPO observation uses only the discovery /
  credential / lateral probabilities, so it is unaffected.
