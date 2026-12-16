# Model card — ADAPT LightGBM behavioural classifier

**Run:** `AI Modules/LightGBM_Module/models/runs/20261216_180813_adapt5/` (Module M2, 2026-12-16)
**Status:** trained and evaluated; **not promoted** (the backend still loads the 2026-12-08 model until the
user approves writing `models/ACTIVE_RUN`).

## What it does
Classifies one 60-second window of Windows event logs (Security, Sysmon, PowerShell, System) into the
attacker's ATT&CK phase and gives a risk score. The output is returned as an `adapt_core.Classification`
(schema 1.1) and feeds the 12-value PPO observation.

| Class (`adapt5`) | Covers |
|---|---|
| discovery | account, domain, network and system discovery |
| credential_access | credential dumping, Kerberoasting, brute force ... |
| lateral_movement | remote services, PsExec/WMI/WinRM, pass-the-hash ... |
| privilege_escalation | privilege escalation **and persistence** (services, run keys, accounts ...) |
| post_exploitation | execution / C2, defense evasion, collection / impact |

## Data (public datasets only, ADR-015)
1,170 attack sessions, 2,782 windows: Splunk attack_data 542 sessions, EVTX-to-MITRE 265, EVTX-ATTACK-SAMPLES
249, Mordor 114. Sessions per class: post_exploitation 483, privilege_escalation 306, credential_access 164,
lateral_movement 127, discovery 90. Labels come from each recording's ATT&CK technique / tactic (one label per
recording). There is **no benign class** (no real benign logs are available).

## Inputs
40 behaviour counts per window (event-ID categories, LSASS access, Kerberos/NTLM, logon types, technique
keyword families, distinct hosts/users/images) + a "bag of binaries" of process/parent/target/DLL names
(rebuilt from the training data). Recording-style features (window length, event rate, channel mix) and
log-collector names (splunk, sysmon, winlogbeat, atomic ...) are excluded, because they identify the dataset
rather than the attacker.

## Evaluation (honest protocol)
- Fixed hold-out test: 235 sessions / 557 windows (20 %, stratified, grouped by session, seed 2026), used once.
- Development: repeated grouped CV (5 folds × 3) on the other 935 sessions.

| Metric | Dev CV (mean ± sd) | **Held-out test** |
|---|---|---|
| Window accuracy | 0.587 ± 0.043 | **0.553** |
| Macro-F1 | 0.495 | **0.438** |
| Balanced accuracy | 0.476 | 0.430 |
| Session accuracy (vote) | 0.571 | 0.549 |
| Majority-class baseline | 0.475 | 0.474 |

Held-out per class (precision / recall): discovery 0.35 / **0.10**, credential_access 0.67 / 0.52,
lateral_movement 0.31 / 0.38, privilege_escalation 0.49 / 0.37, post_exploitation 0.60 / 0.78.

**The proposal targets (accuracy ≥ 0.80, macro-F1 ≥ 0.65) are not met.** The model is clearly better than
guessing (+8 points over the majority class on the hold-out set; credential access is recognised best), but it
is not reliable enough to act on alone. Discovery is mostly confused with post-exploitation.

## Why the old numbers looked better
The 2026-12-08 model reported 0.759 accuracy. That run used 4 classes where one class held 71 % of the windows
(baseline 0.707), had no separate test set, and its top feature was `splunk-winevtlog.exe`, a log collector
that only appears in one dataset. Experiment E0 reproduced 0.761 with that setup. See `docs/ml-documentation.md`.

## Limits and risks
- Label noise: a recording's label is applied to all of its windows, including background activity.
- Trained on lab recordings of public datasets; the ADAPT decoys' logs (M6/M7) may look different.
- No benign class: every window is assumed to be attacker activity (the decoys should see no legitimate users).
- AD-attack second head: fit on all data but not re-evaluated in M2.

## Use
`ADAPTPredictor(path).predict_canonical(events)`. The model file is verified against `MANIFEST.sha256.json`
before it is unpickled. Median latency is under 50 ms per window on the i5-12400 (tested).
