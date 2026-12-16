# M2 plan: Behavioural Analysis (LightGBM)

**Status:** DRAFT for approval (2026-12-16). No training has been run and no model file changed.
**Done when (module plan):** grouped-CV accuracy ≥ 0.80 **and** macro-F1 ≥ 0.65 on public data; predictor tests
pass; prediction ≤ 50 ms.

## 1. Where the current model stands (saved report, trained 2026-12-08)
| Measure | Value | Note |
|---|---|---|
| Window accuracy (grouped CV, 3×5 folds) | 0.759 ± 0.033 | |
| Always guessing `post_exploitation` | **0.707** | The model is only 5 points better than this |
| Macro-F1 / balanced accuracy | 0.532 / 0.493 | Target macro-F1 is 0.65 |
| Session accuracy (majority vote) | 0.725 | |
| Recall: discovery / credential / lateral / post-expl. | 0.34 / 0.38 / 0.32 / 0.93 | Small classes are mostly predicted as post-exploitation |

Data: 1,180 sessions → 2,791 windows. `post_exploitation` = 4 source classes (privilege escalation,
execution/persistence, defense evasion, collection) and is 71 % of the windows.

## 2. Problems found
1. **Dataset shortcut (leakage).** The most important feature is `tok[proc:splunk-winevtlog.exe]`, and
   `splunk-powershell.exe` / `sysmon64.exe` are also in the top 20. These are the log-collection agents of one
   dataset (Splunk attack_data), not attacker behaviour. They tell the model which dataset a window came from, and
   that dataset is 74 % post-exploitation. They will never appear in our lab, so part of the 0.759 is not real.
2. **Class imbalance.** The small classes have 91–165 sessions against 796 for post-exploitation.
3. **Label noise.** Each recording gets one label from its MITRE technique, so background windows in a long
   recording carry the attack label too.
4. **No fixed held-out test set.** ADR-015 says SC-3 is measured on a held-out, session-grouped public split; today
   there is only cross-validation, and the same CV is used for every tuning decision.
5. **Missing reader.** EVTX-to-MITRE (277 sessions) was read with the `evtx` library, which is not installed here.
   `python-evtx` (installed in M0) can read the same files.
6. **Overwrites.** `train.py` overwrites `models/lgbm_adapt.pkl` and `training_report.json`, and deletes old files.
   That breaks the "never overwrite checkpoints" rule, so it is fixed before any run.
7. Windows-only features; the lab also produces SSH/web/DB events (`CanonicalEvent`, M1).

## 3. Approach
### 3.1 Safe, reproducible runs (first, no training)
- `train.py` writes every run to `models/runs/<run_id>/`: model bundle, report, config snapshot, data-version hash
  (list of session ids), and `MANIFEST.sha256.json` (adapt_core integrity). The current `lgbm_adapt.pkl` stays
  untouched until you approve promoting a new run.
- EVTX reader: use `evtx` if present, otherwise `python-evtx` (no new install).
- Fix: test constant in `tests/core/test_core_properties.py` (post_exploitation weight 0.70 → 0.80, as in config).

### 3.2 Evaluation protocol (fixed before any tuning)
- **Held-out test split:** 20 % of sessions, stratified by class, grouped by session, fixed seed, stored as a session
  list. Never used for tuning. Reported once, at the end, for SC-3.
- **Development:** repeated StratifiedGroupKFold (3×5) on the other 80 % for every experiment.
- Metrics: window accuracy, macro-F1, balanced accuracy, per-class recall, session accuracy (majority vote and
  mean-probability vote), majority-class baseline, confusion matrix.

### 3.3 Experiments (one change at a time, each logged with its numbers)
| # | Change | Why |
|---|---|---|
| E0 | Reproduce the current model on rebuilt data | Baseline; the only long run (raw parsing ≈ 15–30 min, ≈ 8 GB RAM) |
| E1 | Remove collector/agent tokens (Splunk, Sysmon, Winlogbeat, NXLog…) | Remove the shortcut; honest numbers |
| E2 | Add canonical event-type counts from `adapt_core.mapping` | Source-independent features; same features for lab logs |
| E3 | Drop windows with no attack evidence inside labelled recordings | Reduce label noise |
| E4 | Class weighting + per-class decision thresholds tuned for macro-F1 | Better small-class recall |
| E5 | Small hyper-parameter grid (leaves, depth, learning rate, trees) | Fit to the cleaned data |
| E6 | Session decision by mean probability across windows | SC-3 is about sessions |

E1–E6 reuse the cached window matrix, so each takes seconds to a few minutes on CPU.

### 3.4 Deliverables
- Best configuration → final model trained on the 80 % split, evaluated once on the held-out 20 %; deployed model
  then fit on all data, saved as a new run with hashes.
- `predict.py`: loads a chosen run and **verifies its SHA-256 before unpickling**; new `predict_canonical(events)`
  taking `CanonicalEvent` lists and returning an `adapt_core.Classification`.
- Defined risk score: phase-weighted probability (as now) + honeytoken hit + activity rate, documented.
- Tests: predictor, canonical input, hash check, latency ≤ 50 ms. Model card `docs/model-card-lightgbm.md`;
  `docs/ml-documentation.md` updated.

## 4. Risk: the targets may not be reachable honestly
With the shortcut removed, accuracy will probably **drop** first. 0.80 accuracy is only 9 points above always
guessing the biggest class, and macro-F1 0.65 needs much better small-class recall from public data with noisy
labels. I will try every experiment above and report the real numbers. If the targets are not met, the report will
say so, with the best honest result, and this becomes a point for the supervisor (e.g. measure SC-3 at session
level, or as macro-F1).

## 5. Decisions (taken 2026-12-16)
1. **Plan approved**, including removing the shortcut tokens and the fixed held-out test split.
2. **5 classes (`adapt5`, D-08 / ADR-019):** discovery, credential_access, lateral_movement,
   privilege_escalation (incl. persistence), post_exploitation. Persistence got its own source label (8).
3. **Runs approved:** E0 (long rebuild) and the short experiments E1–E6 on cached data.
4. **EVTX reader:** installed `python-evtx` is used as a fallback (no install); the reader on all 293 files
   gave 265 sessions in 31 s (3 skipped, no class).

## 6. Implementation status
- Done: persistence label split + `adapt5`; python-evtx fallback; versioned runs (`models/runs/<run_id>/`,
  manifest, config snapshot, hold-out list); fixed hold-out split; collector-token blocklist; optional
  canonical-event counts (E2), evidence filter (E3), decision-weight tuning (E4); experiment mode
  (`--experiment`, `--set`, `--protocol legacy`); predictor hash check, decision weights, `predict_canonical`,
  latency test; `adapt_core` schema 1.1.
- Results: see `docs/ml-documentation.md` (filled in as the experiments run).
