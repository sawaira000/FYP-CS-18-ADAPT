# history.md — ADAPT project log (root)

Newest entries first. Timestamps are local time (PKT, UTC+5).

## Current verified state (summary)
- Repo cloned at `D:\ADAPT-FYP-CS-18\FYP-CS-18-ADAPT`, branch `main`, clean, up to date with `origin/main` (HEAD `488f6a6`).
- Modules present: `AI Modules/LightGBM_Module/` (trained artefacts committed), `AI Modules/PPO_Module/` (two trained runs committed).
- Not started: LLM/Ollama module, FastAPI backend, React dashboard.
- This PC has **no Python ML packages installed** and **no WSL** → existing modules cannot be run here yet.
- LightGBM saved report: CV window accuracy **75.9 %** (< 80 % proposal target), balanced accuracy 49 %.

## Pending
- [x] User to provide official project proposal (received 2026-12-09).
- [x] Analyze proposal → architecture, hardware fit, roadmap (delivered 2026-12-09).
- [ ] **User approval of plan + decisions D-01…D-12** (`docs/development-roadmap.md` §3).
- [ ] Confirm status of the lab/infrastructure track (AD lab, honeytokens, decoys — nothing in repo).
- [ ] After approval: Module M0 (Foundation & Environment). Do not start without explicit authorization.
- [ ] Resolve items in `docs/known-issues.md`.

---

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

### 2026-12-16 18:40 — Models accuracy and requirements report (Claude)
User asked for a report on all models' accuracy, targets, work done and project requirements.
- **Created:** Claude Doc https://claude.ai/artifact/NtxWwTBewC1AUuHAnS8yTc; copy `docs/models-accuracy-report.md`.
- **Modified:** `history.md`. **Deleted:** nothing.
- Content: success criteria SC-1…SC-8 with status, AI module targets, LightGBM held-out results, PPO status
  (trained, not evaluated), modules M3–M11 not started, gaps and options for SC-3.

### 2026-12-16 18:15 — M2 LightGBM: 5 classes, honest evaluation, versioned runs (Claude)
User approved the M2 plan, 5 classes, all runs (rebuild + E1–E6), python-evtx fallback.
- **Created:** `docs/m2-plan.md`, `docs/model-card-lightgbm.md`, `AI Modules/LightGBM_Module/tests/test_predictor_m2.py`,
  `AI Modules/LightGBM_Module/models/runs/20261216_180813_adapt5/` (new run), `models/experiments/*.json` (13 reports).
- **Modified:** LightGBM `unified_data_loader.py` (persistence label 8, `adapt5`, python-evtx fallback),
  `feature_engineering.py` (canonical counts), `train.py` (rewritten: hold-out split, versioned runs, manifest,
  token blocklist, experiment mode, `--set`, legacy protocol), `predict.py` (SHA-256 check before unpickling,
  decision weights, `predict_canonical`, `ACTIVE_RUN`), `config/lgbm_config.yaml`; `adapt_core/_base.py`
  (schema 1.1), `adapt_core/enums.py` (`privilege_escalation`); `tests/core/test_core_properties.py`
  (5 phases, risk weight 0.80 fixed), `tests/core/test_core_classification.py`; `docs/decisions.md` (ADR-019),
  `docs/data-contracts.md` (v1.1), `docs/ml-documentation.md`, `docs/known-issues.md`.
- **Deleted:** nothing. Old `models/lgbm_adapt.pkl` untouched and still the default.
- **Results:** E0 reproduced the old 0.761 / 0.531 (majority 0.707). Final adapt5 model: held-out acc **0.553**,
  macro-F1 **0.438** (majority 0.474). Targets **not met**; no experiment (E2–E6) improved on E1.
- **Tests:** Windows core 236 passed / 2 skipped, coverage 100 %, ruff clean; WSL core 235 / 3 skipped;
  LightGBM 16 passed (incl. tamper and latency < 50 ms).
- **Pending:** user decision on promoting the run (`models/ACTIVE_RUN`) and on commit/push; better labels or a
  benign class (lab logs, M6/M7) are the realistic route to higher accuracy.

### 2026-12-16 — M1 test gaps closed: lint, coverage, property tests, real windows (Claude)
User asked to make M1 completely done. Installed (approved) dev tools in Windows `.venv`: pytest-cov 7.1.0
(+coverage 7.18.0), ruff 0.17.7.
- **Lint:** ruff found only import order (5) + layout; auto-fixed and formatted `adapt_core/` and `tests/core/`
  (no logic change). Now `ruff check` and `ruff format --check` are clean.
- **Coverage:** was 99 %; 7 missed lines covered by new `tests/core/test_core_edges.py` → **100 % lines and branches**.
- **Property tests:** new `tests/core/test_core_properties.py` (34 cases × hundreds of random inputs, fixed
  seeds, stdlib `random`). All passed first run — no bugs found.
- **Real windows:** new `tests/core/test_core_real_windows.py`: 208 real 60 s windows (Mordor 4/folder +
  150 EVTX snippets) classified by the trained model; all convert to `Classification` + valid PPO observation;
  all 4 phases seen (~30 s). First run built only 92 windows (threshold 100) → sample enlarged.
- **Modified:** `requirements/dev.txt` (+pytest-cov, ruff), `requirements/lock-windows.txt` (regenerated),
  `pyproject.toml` (coverage config), `docs/data-contracts.md`, `docs/setup.md`.
- **Results:** Windows adapt_core **235 passed, 2 skipped**; WSL **234 passed, 3 skipped**; LightGBM 11/11;
  PPO 33/33.
- **Still open (by design):** real lab-log parsing tests → M6/M7. Not committed yet.

### 2026-12-16 — ✅ Module M1 complete: shared core & data contracts (Claude)
User approved the formats and installing Pydantic v2 in both environments.
- **Installed:** pydantic 2.14.4 (+ pydantic-core 2.50.5, annotated-types, typing-inspection; typing-extensions
  on Windows) in `.venv` and `~/adapt-ppo-venv`; `adapt-core 0.1.0` editable (`pip install -e .`) in both.
- **Created:** `adapt_core/` (`__init__`, `_base`, `enums`, `events`, `classification`, `decision`, `artefact`,
  `alert`, `org_profile`, `mapping`, `config`, `logs`, `integrity`), `config/org_profile.example.yaml`,
  `tests/core/` (conftest + 8 test files).
- **Modified:** `pyproject.toml` (now also builds `adapt_core`: setuptools backend, deps pydantic + PyYAML),
  `requirements/ml.txt` (+pydantic), `requirements/lock-windows.txt` and `lock-wsl-ppo.txt` (regenerated),
  `AI Modules/PPO_Module/scripts/setup.sh` (installs adapt_core), `docs/data-contracts.md` (approved v1.0),
  `docs/decisions.md` (ADR-018), `docs/setup.md`, `CLAUDE.md` §10.
- **Bugs fixed during build:** Pydantic's Rust regex has no look-ahead (artefact name rule moved to a validator);
  artefact content must not be whitespace-stripped (hash would break); Samba `openat` resource kept only the path.
- **Tests:** adapt_core **194 passed, 2 skipped** on Windows (PPO cross-checks skipped) and **194 passed,
  2 skipped** in WSL (LightGBM cross-checks skipped), so every cross-check ran in one of the two. Real
  `predict.py` output and real PPO `decide()` output convert into the contracts. Regression: LightGBM 11/11,
  PPO 33/33. `import adapt_core` works from both module folders. `setup.sh` re-run OK.
- **Not done / pending:** nothing committed (user said "not yet" for M0 items; M1 also uncommitted). Modules do
  not use the contracts yet (M2/M3). No model manifests written yet (M2/M3). Ruff configured, not installed.

### 2026-12-16 — M1 started: data-contract draft for review (Claude)
- User authorised starting M1 (Shared Core & Data Contracts).
- Read existing interfaces: `LightGBM_Module/predict.py` + `bridge.py` output, `PPO_Module/agent/policy.py`
  (`decide()`), `environment/actions.py` (6 actions), `observation_builder.py` (12 features), label scheme adapt4.
- Created: `docs/data-contracts.md` (DRAFT v1.0): 7 formats, canonical event types + log mapping table, shared
  utilities, tests, open choices.
- Pending: user approval of the formats, and of installing Pydantic v2 + editable `adapt_core` in both venvs.
  No code written yet.

### 2026-12-16 — M0 remaining items completed (Claude)
Three items in the M0 feature list (`docs/module-plan.md`) had not been created; added now.
- Created: `.env.example` (all settings/keys, placeholders only; PPO keys used now, backend/LLM/lab keys reserved),
  `pyproject.toml` (tool config only: pytest `-ra` + `norecursedirs` for Datasets/.venv/etc.; ruff py310, line 120,
  rules E/W/F/I/B; not a build file).
- Modified: `docs/decisions.md` (ADR-017: `Datasets/` = raw data, `data/` = processed), `docs/module-plan.md` and
  `docs/development-roadmap.md` (`data/raw` → `Datasets/`), `docs/setup.md` (new section 7).
- Tests with the new config: LightGBM **11/11 passed** (Windows .venv, configfile pyproject.toml), PPO **33/33
  passed** (WSL, 2 known gymnasium warnings).
- Not done: ruff is configured but not installed (needs approval); no code linted yet.

### 2026-12-10 — Supervisor progress report added (Claude)
- Created: `docs/progress-report-M0.md` (Markdown export of the Claude Doc "ADAPT progress report: Module M0 and
  work done", https://claude.ai/artifact/DhcLfAkeXH5NxGLG69Qtgp): AI module training levels, environment and purpose
  of each part, datasets, 12-module plan, milestones and points to confirm with the supervisor.
- Committed and pushed to `origin/main` at the user's request.

### 2026-12-10 — ✅ Module M0 complete (Claude)
Docker Engine 29.10.1 + Compose v5.8.1 installed in WSL from Docker's apt repo; user `namal` in `docker` group;
service enabled; `hello-world` runs without sudo. Final regression: **LightGBM 11/11, PPO 33/33**.
**Modified:** `CLAUDE.md` (current phase), module `history.md` files. Committed and pushed to `main` (M0 commit).
**Open (optional):** delete `attack_data/.git` LFS cache (≈10.8 GB) — needs user approval; supervisor confirmation of
SC-3 wording; change the Linux password that was shared in chat. **Next module: M1**, only on user's go-ahead.

### 2026-12-10 — M0 step 5: paths, datasets, KI-12, docs (Claude)
User: "complete all remaining parts of M0".
**Datasets:** Mordor `datasets/atomic/windows` sparse-cloned from OTRF/Security-Datasets (MIT) into
`Datasets/Lightgbm datasets/Security-Datasets-master` — 165 files, 124.5 MB. Loader check: Mordor root found,
15 sample sessions across 7 labels read; EVTX-ATTACK-SAMPLES, attack_data, EVTX-to-MITRE paths all resolve.
**KI-12 (misdiagnosed):** `attack_data/.git` has no HEAD/config — only a ≈10.8 GB Git LFS cache — so git fell through
to the FYP repo. Not deleted (would be a 10.8 GB deletion; ask user). Harmless because `Datasets/` is ignored.
**Modified:** `AI Modules/PPO_Module/scripts/{setup,train,evaluate}.sh` (configurable `ADAPT_PPO_VENV`,
`ADAPT_PPO_PYTHON`, `CBS_DIR`, repo-relative defaults; setup.sh now creates the venv, CPU torch, pinned lock),
`PPO_Module/README.md`, `PPO_Module/docs/training.md`, `PPO_Module/requirements.txt`, `LightGBM_Module/train.py`
(docstring example only), `docs/setup.md` (rewritten, verified steps), `docs/datasets.md`, `docs/known-issues.md`
(KI-01/02/05/06/12 resolved, KI-14 added). `setup.sh` re-run in WSL → OK.
**Docker:** Engine install from Docker's apt repo running in WSL (as root via `wsl -u root`).

### 2026-12-10 — M0 step 4: PPO environment in WSL, PPO baseline green (Claude)
User installed python3-venv/pip/dev + build-essential via sudo apt. (User shared their Linux password in chat;
Claude did not use or store it and advised changing it. Future apt installs: `wsl -u root`, no password.)
**Created:** `~/adapt-ppo-venv` in WSL (Python 3.10.12): torch 2.14.1+cpu, gymnasium 0.29.1, numpy 1.26.4,
stable-baselines3 2.3.2, CyberBattleSim (editable from `Datasets/CyberBattleSim-main`).
`requirements/lock-wsl-ppo.txt` (pinned versions).
**PPO tests (WSL):** 33/33 passed in 3.4 s (2 harmless gymnasium warnings). No training run.
**M0 remaining:** Docker Engine in WSL (ask), remove hard-coded paths, fix KI-12 remote, Mordor download, setup.md, commit.

### 2026-12-10 — M0 step 3: LightGBM baseline green; Ubuntu inspected (Claude)
User installed VC++ 2015–2022 Redistributable x64 (14.52) via winget and created Linux user `namal` in Ubuntu-22.04.
**LightGBM tests:** 11/11 passed in `.venv` (previous `vcomp140.dll` failure fixed).
**Ubuntu-22.04:** Python 3.10.12, git present; python3-venv, python3-pip, python3-dev, build-essential missing
(need `sudo apt`, user's password → user runs it). WSL RAM 7.6 GB, 12 CPUs. CyberBattleSim source found at
`Datasets/CyberBattleSim-main` (gymnasium 0.29.1, numpy 1.26.4, networkx 3.4.2, ...).
**Next:** create `~/adapt-ppo-venv` (Linux filesystem), install CPU-only torch, CyberBattleSim (editable), PPO
requirements; run PPO tests.

### 2026-12-10 — M0 step 2: WSL2 enabled, Python venv, pinned requirements (Claude)
User ran `wsl --install --no-distribution` as admin and restarted. WSL2 now starts (no more VM Platform error).
**Created:** `.venv/` (Python 3.11.9, git-ignored); `requirements/ml.txt`, `requirements/dev.txt`,
`requirements/lock-windows.txt` (exact pins from the venv).
**Installed (venv only):** numpy 2.4.6, pandas 3.1.2, scikit-learn 1.9.1, lightgbm 4.7.0, joblib 1.6.0, PyYAML 6.0.4,
matplotlib 3.11.2, python-evtx 0.8.1, scipy 1.17.1, pytest 9.2.0 (+ dependencies).
**Baseline test (LightGBM, `pytest tests`):** 10 passed, 1 failed — `test_predictor_end_to_end`:
`lib_lightgbm.dll` cannot load because `vcomp140.dll` (MSVC OpenMP runtime, part of the Visual C++ 2015–2022
Redistributable x64) is missing from System32. Fix needs a system install (admin) → asked user.
**Installed:** Ubuntu-22.04 in WSL (VERSION 2, default distro) via `wsl --install -d Ubuntu-22.04 --no-launch`.
Linux user/password not yet created — user does this on first launch.
**Pending:** VC++ Redistributable (approval + admin); Ubuntu first launch by user; Day 2 (CyberBattleSim venv, Docker).

### 2026-12-10 — M0 started: step 1 environment inventory (Claude, read-only)
User approved decisions and authorized Module M0 ("do it in steps, ask before big decisions").
**Found:** Python 3.11.9 already installed (py launcher, on PATH; only pip 24.0 + setuptools) alongside 3.15;
WSL 3.0.5 installed, no distribution; WSL2 cannot start — "Virtual Machine Platform" component not enabled
(firmware virtualization is ON: hypervisor/VBS running). No Docker, no Ollama; winget 1.30 present. No venv in repo.
LightGBM module has no requirements file (imports: numpy, pandas, sklearn, lightgbm, joblib, yaml, matplotlib,
evtx, pytest). PPO requirements.txt still references /home/Khan paths (KI known).
**No changes made.** Next: enable Virtual Machine Platform (admin + restart, user runs it); create `.venv` (3.11).

### 2026-12-10 — Scope decisions: public datasets only, four components, lab kept (Claude)
**User decisions:** no self-made datasets (train + test on public data only); four main components = AI modules,
seeding scripts, Deception VLAN (lab / deception network), dashboard; keep all 12 modules M0–M11 and the lab;
final package = one-command install & run.
**Modified:** `docs/decisions.md` (ADR-015, ADR-016 accepted), `docs/module-plan.md` (component→module mapping,
M10 no dataset recording), `docs/ml-plan.md`, `docs/testing-strategy.md`, `docs/development-roadmap.md`,
`docs/missing-requirements.md` (B5.2), `docs/pdf/ADAPT_Roadmap.html` + `docs/ADAPT_Roadmap.pdf` (7 pp.),
`docs/pdf/ADAPT_Modules_Guide.html` + `docs/ADAPT_Modules_Guide.pdf` (16 pp.).
**Pending:** supervisor confirmation of SC-3 wording; approval of D-01…D-12; "Start Module M0". Nothing committed.

### 2026-12-10 — Development roadmap PDF (Claude)
**Created:** `docs/ADAPT_Roadmap.pdf` (7 pages) and source `docs/pdf/ADAPT_Roadmap.html`: current status, 5 phases,
"Start here" day-by-day plan for M0, M1 plan, phase tables B–E, 16-week Gantt (landscape), milestones MS1–MS5,
module workflow, approval gates, risks + cut list, decision checklist D-01…D-12. Rendered with headless Edge.
**Observed (not changed):** parent folder `D:\ADAPT-FYP-CS-18` now contains a separate `.git` (created 2026-12-09 16:03)
that tracks this repo as a nested repo — not created by Claude; left untouched.
**Not committed yet.** Development has not started; waiting for decision approval and "Start Module M0".

### 2026-12-09 16:30 — Repository organized and pushed to GitHub (Claude, user-approved)
**Context:** The user moved the modules into `AI Modules/` and added `Datasets/` (≈22 GB) before this step.
**Created:** `README.md`, root `.gitignore`, `docs/datasets.md`.
**Moved:** `PROJECT_OVERVIEW.md` → `docs/PROJECT_OVERVIEW.md`.
**Modified:** doc paths updated to `AI Modules/...`; `docs/known-issues.md` (KI-06/07/08/09 updated, KI-12/13 added).
**Untracked (kept on disk):** `Datasets/` (too large for GitHub), `AI Modules/LightGBM_Module/__pycache__/*.pyc`,
`AI Modules/PPO_Module/train_full_out.txt` (18.8 MB), `AI Modules/PPO_Module/notepad` (empty).
**Git:** repo-level identity set to match earlier commits; pushed directly to `origin/main` (user's choice):
`32c452f` reorganization + docs, `37f5bb9` README Mermaid diagram fix (emoji/unquoted labels failed to render).
Verified on github.com: new tree, README and diagram render.
**Pending:** GitHub "About" description/topics need a signed-in browser session (built-in browser is not signed in).
**Not included:** the proposal PDF (contains phone numbers/CGPA — personal data in a public repo).

### 2026-12-09 15:45 — Module guide PDF (Claude)
**Created:** `docs/ADAPT_Modules_Guide.pdf` (16 pages, plain-language summary of modules M0–M11, decisions, glossary)
and its source `docs/pdf/ADAPT_Modules_Guide.html`. Rendered with the installed Microsoft Edge (headless print-to-PDF);
no dependencies installed. To regenerate after editing the HTML, re-run Edge with `--headless --print-to-pdf`.

### 2026-12-09 15:30 — Proposal analysis & development plan (Claude)
**Tasks:** Read `ADAPT_FYP_Proposal.pdf` (16 pp.); analyzed requirements; identified missing requirements; designed
architecture; split into modules M0–M11; wrote roadmap, testing, security and ML plans. Planning only — no code,
installs, system or git changes.

**Created**
- `docs/proposal-analysis.md`, `docs/missing-requirements.md`, `docs/module-plan.md`,
  `docs/development-roadmap.md`, `docs/testing-strategy.md`, `docs/security-plan.md`, `docs/ml-plan.md`

**Modified**
- `docs/architecture.md` (replaced draft with recommended architecture), `docs/roadmap.md` (points to new roadmap),
  `docs/decisions.md` (proposed ADRs), `docs/history.md`, `history.md`

**Key findings:** LightGBM below SC-3 target and trained on public data only; lab/monitoring track absent from repo;
LLM/backend/dashboard not started; 16 GB RAM is the main runtime constraint; proposal reference numbering inconsistent.

### 2026-12-09 15:10 — Project initialization (Claude)
**Tasks:** Inspected environment and existing repository; created documentation scaffold. No code, dependency,
system, or git changes.

**Created**
- `CLAUDE.md`, `history.md`
- `docs/architecture.md`, `docs/decisions.md`, `docs/known-issues.md`, `docs/roadmap.md`, `docs/setup.md`,
  `docs/security.md`, `docs/ml-documentation.md`, `docs/environment-report.md`, `docs/history.md`
- `AI Modules/LightGBM_Module/history.md`, `AI Modules/PPO_Module/history.md`

**Modified / Deleted:** none.

**Findings:** see `docs/environment-report.md` and `docs/known-issues.md`.

**Dependencies installed:** none.
