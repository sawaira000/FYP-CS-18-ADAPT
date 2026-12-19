# M3 plan: Adaptive Engine (PPO)

**Status:** APPROVED and carried out 2026-12-19. Results: `docs/model-card-ppo.md`. Reward and decision time met;
SC-4 not met under the strict rule below. Sections 1–3 describe the state before M3.
**Done when (module plan):** PPO mean reward above the random **and** fixed baselines with non-overlapping 95 % CI on
≥ 2 attacker profiles; action mix differs between ≥ 2 profiles (SC-4); decision ≤ 20 ms.

## 1. What the previous work already gives us
Environment, 6 actions, 12-value observation, reward, 4 attacker profiles, 3 baselines, training and evaluation
scripts. Tests 33/33 pass (re-run 2026-12-19). Decision time: p95 ≈ 0.5 ms in WSL.

| Agent | Trained on | Steps |
|---|---|---|
| A `run_20261208_145027` | random attacker only, older reward weights | 200,000 (24 min) |
| B `run_20261208_155227` | all 4 profiles, current reward weights | 300,000 (57 min) |

## 2. Measured now (100 episodes per profile, same seeds for every policy, current reward)
Mean episode reward ± 95 % CI half-width:

| Policy | random | credential_harvester | data_thief | lateral_mover |
|---|---|---|---|---|
| Agent A | 148.2 ± 8.0 | 217.0 ± 9.4 | 97.9 ± 5.8 | 216.2 ± 10.7 |
| Agent B | 129.5 ± 7.6 | 218.6 ± 11.2 | 81.9 ± 5.7 | 208.6 ± 12.1 |
| Random baseline | 81.2 ± 6.9 | 111.8 ± 11.5 | 60.6 ± 4.6 | 116.5 ± 13.9 |
| Fixed baseline | 119.9 ± 7.5 | 199.5 ± 11.4 | 76.3 ± 5.3 | 187.2 ± 10.4 |
| Setup playbook (static, strongest) | 152.4 ± 8.2 | 226.8 ± 9.8 | 96.9 ± 6.2 | 217.7 ± 11.6 |

| Criterion | Agent A | Agent B |
|---|---|---|
| Beats random, CIs apart (≥ 2 profiles) | Yes, 4 of 4 | Yes, 4 of 4 |
| Beats fixed, CIs apart (≥ 2 profiles) | Yes, 3 of 4 | **No, 0 of 4** |
| Action mix differs between profiles (SC-4) | **No** in practice: at most 1 % of actions differ | Yes: 11–53 % of actions differ |
| Beats the static setup playbook | No | No, clearly worse on 2 of 4 |

**No single agent passes everything.** A scores well but plays a fixed script (expose, monitor, then ~91 % "maintain").
B adapts, but its changes cost more reward than they earn.

## 3. Problems found
1. **Neither agent ever uses `update_fake_documents`.** Scripted check: planting documents once after setup gains
   +17.8 ± 6.6 over the setup playbook against data_thief. So adapting can pay off; the agents did not learn it.
   Rotating credentials showed no certain gain over the playbook (+5 to +10, within or near the error margin).
2. **The live observation does not match the simulator's.** `features_to_ppo_observation` fills at least these
   values with a different meaning than the agent was trained on:

   | Value | Simulator (training) | LightGBM bridge (live) |
   |---|---|---|
   | attacker_activity | share of attacker actions that succeeded | events in window / 100 |
   | discovery, credential | new finds this turn / actions | keyword counts or class probability |
   | lateral_movement, decoy_interaction, information_gain | running total for the episode | this window only |
   | detection | any decoy contact detected so far | risk score ≥ 0.6 |
   | attacker_progression | owned nodes / all nodes | hosts seen / 10 |

3. **PPO cannot run on Windows today:** torch and stable-baselines3 are not installed there, so the bridge returns
   LightGBM results only.
4. **The bridge picks the "newest" model by file date.** Both files have the same date after a git clone, so the
   choice is arbitrary. The PPO file is also not hash-checked before loading.
5. **χ² on single steps is the wrong SC-4 test:** steps in one episode are not independent, and with 6,000 steps even
   a 1 % difference is "significant" (Agent A). Use an episode-level permutation test **and** a minimum effect.

## 4. Proposed work
1. **Evaluation tool:** extend `evaluation/` with 95 % CIs, paired differences, the episode-level SC-4 test
   (p < 0.05 and ≥ 10 % of actions differ) and latency; write each report to its own folder.
2. **Retrain (CPU, WSL):** 3 training seeds, 300,000 steps each, all 4 profiles, reward weights unchanged so results
   stay comparable. First fix exploration so document planting is tried (entropy, normalised rewards), checked with
   short runs. New files only; agents A and B are kept.
3. **Pick the agent on development seeds, then test once** on fresh seeds never used before. Seeds from 50000 were
   used for this analysis, so they count as development. Report the setup playbook too, not only the weak baselines.
4. **Observation adapter:** keeps session totals and produces the 12 values with the simulator's meaning.
   `attacker_activity` and `attacker_progression` can only be approximated from logs; this will be documented.
5. **Windows inference without new installs:** export the small policy network to a plain NumPy file, check it gives
   the same actions as the original, and load it with the SHA-256 check. The active model is named explicitly.
6. **Tests, model card, ADR, history.**

## 5. Risks
- Retraining may still not beat the setup playbook. That is not a pass criterion, but it would be reported.
- All results are from a simulator. Behaviour on real decoy logs can only be checked in M6/M7/M10.

## 6. Decisions needed
1. Approve the plan, including the stricter SC-4 test.
2. Approve training: short tuning runs plus 3 runs of 300,000 steps (the last one took 57 min on CPU; 3 in parallel).
3. Windows inference: NumPy export (recommended, no install) or install torch + stable-baselines3 in `.venv`.
