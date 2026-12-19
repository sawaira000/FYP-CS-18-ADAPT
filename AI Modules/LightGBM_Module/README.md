# ADAPT LightGBM Module — Behavioural Analysis

**Project:** ADAPT — Autonomous Dynamic AI-Driven Deception Platform for Proactive Attack Detection
**Module:** attacker intent / ATT&CK-phase classification and risk scoring from decoy event logs
**Status:** v2.0 — retrained on real data with a leak-free, session-grouped evaluation

---

## What this module does

For every 60-second window of Windows events coming from the decoys
(Security, Sysmon, PowerShell and System channels), the module:

1. measures the behaviour in the window (47 indicators + names of the binaries/DLLs involved),
2. classifies the attacker's phase with LightGBM,
3. computes a risk score: `risk = Σ P(phase) × risk_weight(phase)`,
4. builds the 12-feature observation the PPO agent expects (`bridge.py` then asks PPO for a deception action).

---

## Files

```
LightGBM_Module/
├── feature_engineering.py   raw events → normalised schema → window behaviour vector
│                            + PPO observation mapping (feature order locked to PPO)
├── unified_data_loader.py   labelled sessions from Mordor + EVTX-ATTACK-SAMPLES
│                            (+ optional real benign logs); label schemes
├── train.py                 builds windows, grouped CV evaluation, trains, saves bundle
├── evaluate.py              prints the report, writes confusion-matrix / importance PNGs
├── predict.py               ADAPTPredictor — real-time inference for the backend
├── bridge.py                ADAPTBridge — LightGBM → PPO in one call
├── config/lgbm_config.yaml  label scheme, risk weights, hyper-parameters
├── models/lgbm_adapt.pkl    model bundle (model, encoder, features, vocabulary, risk weights)
├── models/training_report.json
└── tests/test_pipeline.py   8 tests (features, PPO contract, end-to-end prediction)
```

---

## Data

| Source | Sessions used | Sample unit |
|---|---|---|
| Security-Datasets (Mordor), `atomic/windows/*` | 111 JSON recordings (38 network-only `.cap` zips skipped; `collection`, `other` skipped) | 60 s windows (min 3 events) |
| EVTX-ATTACK-SAMPLES `evtx_data.csv` | 249 files | whole file (median 5 events) |

The **session** (one recording / one EVTX file) is the unit for splitting:
no recording ever contributes samples to both training and testing.

**No benign data exists in either dataset.** v1 created "benign" rows by
relabelling attack rows with random event IDs; that made 99.9 % of the test
set "benign" and produced a meaningless 99.87 % accuracy with 0 % recall on
every attack class. v2 classifies attacker **intent**, which fits the
deception setting (legitimate users never touch decoys). Real benign logs
from the ADAPT lab can be added any time with `--benign_dir`.

### Label schemes (`label_scheme` in the config)

- `adapt4` (default): discovery · credential_access · lateral_movement · post_exploitation
  (= privilege escalation, execution, persistence, C2, defense evasion). Matches the
  proposal's threat model (AD enumeration → credential attacks → lateral movement) and
  the PPO observation, which has exactly these three attacker features.
- `attack6`: discovery · credential_access · lateral_movement · privilege_escalation ·
  execution_persistence · defense_evasion.

---

## Usage

```bash
pip install lightgbm scikit-learn pandas numpy pyyaml joblib pytest   # matplotlib optional
python train.py            # first run reads the raw datasets (~5 min), then cached
python train.py --rebuild  # re-read raw datasets after changing features
python evaluate.py         # metrics + PNG figures
python predict.py --test   # one demo window
python bridge.py --test    # LightGBM → PPO (no torch needed)
python -m pytest tests -q
```

Backend:

```python
from bridge import ADAPTBridge
bridge = ADAPTBridge(total_nodes=14, decoy_hosts={"fs-decoy-01"}, honey_accounts={"svc_backup"})
result = bridge.run(events_of_last_60s, session_id="s1", previous_action=a,
                    exposed_decoys=n, monitoring_level=m)
bridge.end_session("s1")               # when the attacker session closes
result["lgbm"]["attack_phase_name"], result["lgbm"]["risk_score"], result["ppo"]["action_name"]
```

---

## Results (adapt4, 3 × 5-fold StratifiedGroupKFold, unseen sessions)

| Metric | Value |
|---|---|
| Accuracy | **0.597 ± 0.056** |
| Balanced accuracy | 0.461 ± 0.069 |
| Macro F1 | 0.453 ± 0.069 |
| Session accuracy (majority vote) | 0.620 ± 0.045 |

| Class | Precision | Recall | F1 |
|---|---|---|---|
| discovery (17 sessions) | 0.25 | 0.20 | 0.22 |
| credential_access | 0.41 | 0.39 | 0.40 |
| lateral_movement | 0.49 | 0.51 | 0.50 |
| post_exploitation | 0.73 | 0.74 | 0.73 |

For comparison, `attack6` reaches ≈ 0.50 accuracy / 0.47 macro-F1 under the same evaluation.

**The proposal target (≥ 80 % accuracy) is not met on these public datasets.** Reasons:

1. Labels are per recording, but a recording contains several tactics (a "lateral movement" run
   also executes payloads and uses credentials), so window labels are noisy.
2. The two sources look very different (Mordor: thousands of background events per minute;
   EVTX samples: ~5 curated events). Recording-style features (event count, duration, channel
   mix) let the model recognise the *dataset* instead of the behaviour, so they are excluded.
3. Discovery has only 17 sessions; AD-specific attacks (Kerberoasting, password spraying) are rare.

The proposal states the 80 % target on the **controlled attacker-session dataset**, i.e.
sessions recorded in the ADAPT lab. Recommended path: record labelled scenario runs on the
decoys (one technique per run, known start/end time), plus normal-activity logs for a benign
class, add them as additional sources, and report both public-data and lab results.

---

## Feature → PPO observation

**Since M3 the bridge does not use this mapping.** It builds the PPO input from canonical events
(`PPO_Module/environment/live_observation.py`, ADR-020). The function below remains for existing callers.

`features_to_ppo_observation()` fills the PPO's attacker features with the larger of a capped
measured count and the LightGBM probability of the matching phase (e.g. `credential_access =
max(cap(kw_cred + lsass_access + TGS + explicit creds, 15), P(credential_access))`).
`detection = 1` when risk ≥ 0.6. Controller features (previous action, exposed decoys,
monitoring level, last action success) are passed in by the backend.
