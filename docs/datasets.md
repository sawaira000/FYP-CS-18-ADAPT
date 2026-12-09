# Datasets

Datasets are **not stored in this repository** (≈22 GB, includes files > 100 MB and third-party git clones).
Place them locally under `Datasets/` (git-ignored) with the layout below.

| Dataset | Source | Used by | Local path |
|---|---|---|---|
| Security-Datasets (Mordor) — OTRF | https://github.com/OTRF/Security-Datasets | LightGBM | `Datasets/Lightgbm datasets/Security-Datasets-master/` |
| EVTX-ATTACK-SAMPLES | https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES | LightGBM | `Datasets/Lightgbm datasets/external/EVTX-ATTACK-SAMPLES/` |
| EVTX-to-MITRE-Attack | https://github.com/mdecrevoisier/EVTX-to-MITRE-Attack | LightGBM | `Datasets/Lightgbm datasets/external/EVTX-to-MITRE-Attack/` |
| Splunk attack_data (Git LFS) | https://github.com/splunk/attack_data | LightGBM | `Datasets/Lightgbm datasets/external/attack_data/` |
| CyberBattleSim (Microsoft) | https://github.com/microsoft/CyberBattleSim | PPO (simulator) | `Datasets/CyberBattleSim-main/` (installed into the WSL venv) |

## Getting them
```bash
git clone https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES "Datasets/Lightgbm datasets/external/EVTX-ATTACK-SAMPLES"
git clone https://github.com/mdecrevoisier/EVTX-to-MITRE-Attack "Datasets/Lightgbm datasets/external/EVTX-to-MITRE-Attack"
git clone https://github.com/splunk/attack_data "Datasets/Lightgbm datasets/external/attack_data"   # needs git-lfs, very large
git clone https://github.com/microsoft/CyberBattleSim "Datasets/CyberBattleSim-main"
```
Each dataset keeps its own licence; check the upstream repository before redistributing.

Dataset paths are configured in `AI Modules/LightGBM_Module/config/lgbm_config.yaml` (moving them to environment
variables is tracked as KI-05 in `known-issues.md`).
