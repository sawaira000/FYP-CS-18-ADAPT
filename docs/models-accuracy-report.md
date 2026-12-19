# ADAPT models: accuracy, targets and project requirements

Dec 16, 2026 · @Habib Ur Rehman

## Summary

The PPO agent now meets its targets in the simulator; the LightGBM model does not. The LightGBM classifier scores **55.3 % accuracy** on a held-out test, against the **80 %** target (SC-3). The PPO agent (M3, 2026-12-19) beats both baselines and adapts to the attacker (SC-4), but a simple refresh-everything script still scores slightly higher. The LLM generator has not been started.

| Model | Requirement | Target | Achieved | Status |
| --- | --- | --- | --- | --- |
| LightGBM behavioural classifier | SC-3, FR-08 | Accuracy ≥ 0.80, macro-F1 ≥ 0.65, no class recall < 0.50 | Accuracy 0.553, macro-F1 0.438 (held-out test, 5 classes) | Not met |
| LightGBM inference latency | B9 | ≤ 50 ms per window | Median < 50 ms (tested) | Met |
| PPO deception agent | SC-4, FR-09 | Beats random and fixed baselines (non-overlapping 95 % CI) on ≥ 2 attacker profiles; actions differ between ≥ 2 profiles | Beats both baselines on 4 of 4 profiles; up to 56 % of actions differ between profiles (10 % needed) | Met (simulator) |
| PPO decision latency | B9 | ≤ 20 ms (p95) | 0.5 ms | Met |
| LLM generator (Llama 3 8B) | SC-5, FR-10 | ≥ 95 % schema-valid outputs; mean relevance ≥ 4/5 | Module M4 not started | Not started |

The earlier 75.9 % LightGBM figure was not a real result. It came from 4 classes where one class held 71 % of the windows, there was no separate test set, and a log-collector name gave away the dataset.

## Project requirements and targets

The proposal sets 8 success criteria (SC-1 to SC-8). SC-3, SC-4 and SC-5 are the ones the AI models must pass. The numeric targets for the other criteria were proposed in the module plan and still need the supervisor's confirmation.

### Success criteria from the proposal (§4.3)

| ID | Criterion | Measured by | Status |
| --- | --- | --- | --- |
| SC-1 | ≥ 3 categories of deceptive resources deployed (servers, accounts/credentials, documents/shares) | Lab inventory test (M6) | Not started |
| SC-2 | Monitoring records 100 % of interactions with decoys in controlled scenarios | Ground-truth scenario log vs. captured logs (M7, M10) | Not started |
| SC-3 | LightGBM ≥ 80 % classification accuracy | Held-out public test split, sessions never seen in training (M2) | Not met: 55.3 % |
| SC-4 | PPO adapts the environment to ≥ 2 different attacker behaviours | Action mix differs between profiles: episode-level p < 0.05 and ≥ 10 % of actions (M3, ADR-020, ADR-021) | Met in the simulator: up to 56 %; lab evidence open (M10) |
| SC-5 | Llama 3 generates relevant content from the org profile and attacker interest | Team relevance rating ≥ 4/5 on 20 samples (M4) | Not started |
| SC-6 | Dashboard shows sessions, alerts, resources, classifications, risk and actions live | Live demo (M9) | Not started |
| SC-7 | ADAPT vs. static deception: differences in engagement and intelligence collected | ≥ 5 runs each; dwell time, decoys touched, TTPs seen, honeytoken uses (M10) | Not started |
| SC-8 | Prototype, documentation, tests and final demo accepted by the supervisor | Final review (M11) | Ongoing |

### Module completion targets for the AI models

| Module | Done when |
| --- | --- |
| M2 LightGBM | Accuracy ≥ 0.80 **and** macro-F1 ≥ 0.65 on public data; no class recall < 0.50; predictor tests pass; ≤ 50 ms per window |
| M3 PPO | Mean reward above random and fixed baselines with non-overlapping 95 % CI on ≥ 2 profiles (≥ 10 seeds); action mix differs between ≥ 2 profiles; decision ≤ 20 ms |
| M4 LLM | ≥ 95 % of generations pass schema validation; mean relevance ≥ 4/5; latency ≤ 60 s per artefact (8B); graceful failure when the LLM is offline |

### Other proposed performance targets (B9, awaiting approval)

- Event to classification to dashboard alert: ≤ 5 s (p95)
- Sustained log ingestion: ≥ 50 events/s
- Backend test coverage: ≥ 85 % of lines

All training and the SC-3 test use public datasets only (ADR-015). Scripted attacks in the lab are for the demo and the static-baseline comparison, not for training.

## LightGBM behavioural classifier

The 5-class model scores 55.3 % accuracy and 0.438 macro-F1 on 235 held-out sessions, against a guessing baseline of 47.4 %. It is clearly better than guessing but well short of the 80 % target.

**Task.** The model reads one 60-second window of Windows event logs (Security, Sysmon, PowerShell, System) and names the attacker's phase, with a risk score. Its output feeds the PPO agent and the dashboard.

**Data.** 1,170 attack sessions and 2,782 windows from four public datasets: Splunk attack_data (542 sessions), EVTX-to-MITRE (265), EVTX-ATTACK-SAMPLES (249) and Mordor (114). There is no benign class, because no real benign logs are available.

### Held-out test results (run 20261216_180813_adapt5)

| Class | Covers | Precision | Recall | Test windows |
| --- | --- | --- | --- | --- |
| discovery | account, domain, network discovery | 0.35 | 0.10 | 58 |
| credential_access | dumping, Kerberoasting, brute force | 0.67 | 0.52 | 64 |
| lateral_movement | PsExec, WMI, WinRM, pass-the-hash | 0.31 | 0.38 | 42 |
| privilege_escalation | privilege escalation and persistence | 0.49 | 0.37 | 129 |
| post_exploitation | execution, defense evasion, collection | 0.60 | 0.78 | 264 |

Overall: accuracy 0.553, macro-F1 0.438, balanced accuracy 0.430, session accuracy 0.549. Only credential_access and post_exploitation reach the 0.50 recall floor. Discovery is mostly mistaken for post-exploitation.

### How the result was measured, and what changed in M2

| Step | Accuracy | Macro-F1 | Guessing baseline |
| --- | --- | --- | --- |
| Old setup reproduced (4 classes, no test set, shortcut kept) | 0.761 | 0.531 | 0.707 |
| 5 classes, shortcut kept (cross-validation) | 0.593 | 0.503 | 0.475 |
| 5 classes, shortcut removed (cross-validation) | 0.587 | 0.495 | 0.475 |
| Final model on the held-out test | 0.553 | 0.438 | 0.474 |

- **Five classes:** privilege escalation and persistence were split out of post-exploitation (decision D-08, ADR-019).
- **Separate test set:** 20 % of sessions are held out and used once; all tuning uses the other 80 %.
- **Shortcut removed:** names of log collectors such as splunk-winevtlog.exe were the old top feature. They reveal the dataset, not the attacker, so they are now excluded.
- **Tried without gain:** extra event-type counts, dropping quiet windows, class weights, per-class thresholds, five sets of model settings, and per-session voting. All stayed at 0.54–0.59 accuracy.
- **Engineering:** every training run gets its own folder, and the model file is hash-checked before loading. The model returns the shared Classification format in under 50 ms per window.

**Why it stops here.** Each public recording has one label for all its windows, even windows that only show background activity. Errors are spread evenly across the four datasets (51–59 % each), so the model is not cheating on dataset identity; the labels limit it.

## PPO deception agent

The agent beats the random and fixed baselines against all 4 attacker profiles (500 episodes each) and changes up to 56 % of its actions between attackers, so SC-4 is met in the simulator.

- **What it does:** picks one of 6 deception actions (maintain, expose a new decoy, rotate fake credentials, update fake documents, change a decoy service, increase monitoring) from a 12-value observation.
- **Simulator change:** the first agent changed only 8 % of its actions, because old decoys kept paying and waiting was enough. The simulated attackers now remember what they took, have a goal and lose interest (ADR-021). Reward and pass rules are unchanged.
- **It adapts sensibly:** most document updates against the data thief, most service changes against the lateral mover.
- **Weakness:** a script that refreshes everything in turn, ignoring the attacker, scores 5–12 points higher.
- **Decision time:** 0.5 ms (target ≤ 20 ms), on Windows without extra installs.
- **Limit:** simulation only. It shows the agent can adapt, not that real attackers behave this way.

Details: `docs/model-card-ppo.md`.

## LLM generator and other modules

Modules M4 to M11 are not started. None of them can be checked against a target yet.

| Module | Purpose | Main requirement |
| --- | --- | --- |
| M4 LLM (Ollama + Llama 3 8B, local) | Generate fake documents, credentials and records | SC-5, FR-10 |
| M5 Backend (FastAPI) | Connect logs, AI and dashboard | FR-12, FR-14 |
| M6 Deception lab | Isolated decoy network: Samba AD, file share, database, web, SSH | SC-1, FR-02, FR-03 |
| M7 Monitoring | Collect all decoy logs centrally (Loki) | SC-2, FR-05, FR-06 |
| M8 Action executor | Apply PPO actions; register honeytokens | FR-11 |
| M9 Dashboard (React) | Live sessions, alerts, classifications, actions | SC-6, FR-13 |
| M10 Scenarios and evaluation | Scripted attacks; ADAPT vs. static deception | SC-7, FR-16 |
| M11 Hardening and delivery | Security tests, final documentation, demo | SC-8 |

## Work completed so far

Two of the 12 modules are complete (M0, M1). M2 is below target. M3 meets its targets in the simulator.

| Module | Finished | Result | Tests |
| --- | --- | --- | --- |
| M3 PPO | 2026-12-19, targets met in the simulator | More realistic simulated attackers, retrained agent, statistical evaluation, live observation adapter, NumPy serving on Windows, model card | 70 passed (WSL) |
| M2 LightGBM | Built 2026-12-16, below target | 5-class model, honest held-out test, versioned and hash-checked model runs, 13 logged experiments, model card | 16 passed, incl. tamper and latency checks |
| M1 Shared core and contracts | 2026-12-16 | `adapt_core` package: 7 shared data formats, log mapping, config, logging, model integrity checks (schema 1.1) | 236 passed, 100 % line and branch coverage |
| M0 Foundation and environment | 2026-12-10 | Windows Python env (LightGBM), WSL Ubuntu env (PPO + CyberBattleSim), Docker in WSL, pinned dependencies, datasets in place | LightGBM 11/11, PPO 33/33 at the time |

Work up to M2 is on GitHub (`main`). The decisions behind it are recorded as ADR-015 to ADR-019.

## Gaps and what is needed to meet them

SC-3 is the main risk: tuning the model further will not reach 80 % on the current public data. The realistic options change the data or the question, and they need the supervisor's agreement.

1. **Agree how SC-3 is measured.** The proposal says "controlled attacker-session dataset" but names no dataset or class list. Options:
   1. Fewer, broader classes, where the current data is clearer.
   2. Session-level accuracy instead of per-window accuracy.
   3. Accept the honest public-data result and report it with its baseline.
2. **Improve the labels.** Keep only windows that actually show the labelled technique, rather than giving every window of a recording the same label.
3. **Add a benign class** when the lab produces normal background logs (M6, M7). Real decoys see almost no normal users, so attack vs. normal is a simpler and more useful question there.
4. **Confirm SC-4 in the lab (M10)** and compare the agent with the refresh-everything script there.
5. **Build the remaining modules** (M4 to M11) for SC-1, SC-2, SC-5, SC-6 and SC-7.
6. **Confirm the proposed numeric targets** (B9 latencies, coverage, SC-7 engagement metrics) with the supervisor.

The new LightGBM model is saved but not yet the default; the backend still loads the older model until the team approves the switch.

Online version: https://claude.ai/artifact/NtxWwTBewC1AUuHAnS8yTc
