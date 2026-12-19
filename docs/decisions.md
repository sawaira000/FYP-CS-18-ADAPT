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

## ADR-020 — PPO: strict acceptance test, live observation adapter, NumPy serving (Module M3)
- **Date:** 2026-12-19 · **Status:** Accepted (user approved the M3 plan)
- **Acceptance:** the episode is the unit of analysis, not the step. SC-4 needs an episode-level permutation test
  (p < 0.05, corrected for the 6 profile pairs) **and** at least 10 % of actions different. χ² on single steps was
  rejected: steps are not independent, so even a 1 % difference looked significant. Development seeds start at 50000;
  test seeds are used only after the agent is chosen.
- **Observation:** live inputs are built from canonical events with the simulator's own `build_observation()`.
  LightGBM probabilities are no longer mixed in, because the simulator has nothing equivalent. The classification
  still drives risk and alerts. `features_to_ppo_observation()` stays for existing callers but the bridge ignores it.
- **Serving:** the policy is exported to `policy.npz` and run with NumPy, so Windows needs no torch. Files are
  SHA-256 checked. `models/ACTIVE_RUN` names the agent; "newest file" is gone.
- **Consequences:** `ADAPTBridge.run()` needs a `session_id`, and `end_session()` must be called when a session closes.
  Passing SC-4 was reported as not met although one smaller test passed (see `docs/model-card-ppo.md`).

## ADR-021 — Simulated attackers with memory and goals (attacker model v2, M3b)
- **Date:** 2026-12-19 · **Status:** Accepted (supervisor agreed as reported by the user; user approved the plan)
- **Decision:** attackers no longer repeat the same decoy contact, each has one kind of lure it wants, and it turns away
  from decoys with nothing new. The matching deception action makes lures fresh again. Reward, actions, inputs and network
  are unchanged. `environment.attacker_model: v1 | v2`; v1 stays the code default and reproduces old results exactly.
- **Safeguards:** rules, numbers, pre-training limits and the selection rule were written down before the results they
  judge; SC-4 limits unchanged; one final test with 500 episodes per attacker; sensitivity tested.
- **Added baseline:** `refresh_cycle`, a script that ignores the attacker. It scores 5–12 points above the agent.
- **Consequences:** v1 and v2 scores are not comparable. SC-4 is met in simulation only.
